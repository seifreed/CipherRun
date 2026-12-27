<p align="center">
  <img src="https://img.shields.io/badge/CipherRun-TLS%20Security%20Scanner-blue?style=for-the-badge" alt="CipherRun">
</p>

<h1 align="center">CipherRun</h1>

<p align="center">
  <strong>Fast, modular TLS/SSL security scanner and compliance engine built in Rust</strong>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-blue?style=flat-square" alt="License"></a>
  <img src="https://img.shields.io/badge/rust-1.100%2B-orange?style=flat-square" alt="Rust Version">
  <a href="https://crates.io/crates/cipherrun"><img src="https://img.shields.io/crates/v/cipherrun?style=flat-square&logo=rust&logoColor=white" alt="Crates.io Version"></a>
  <a href="https://github.com/seifreed/cipherrun/actions"><img src="https://img.shields.io/github/actions/workflow/status/seifreed/cipherrun/ci.yml?style=flat-square&logo=github&label=CI" alt="CI Status"></a>
  <a href="https://github.com/seifreed/cipherrun"><img src="https://img.shields.io/github/stars/seifreed/cipherrun?style=flat-square" alt="GitHub Stars"></a>
</p>

<p align="center">
  <a href="https://github.com/seifreed/cipherrun/issues"><img src="https://img.shields.io/github/issues/seifreed/cipherrun?style=flat-square" alt="GitHub Issues"></a>
  <a href="https://buymeacoffee.com/seifreed"><img src="https://img.shields.io/badge/Buy%20Me%20a%20Coffee-support-yellow?style=flat-square&logo=buy-me-a-coffee&logoColor=white" alt="Buy Me a Coffee"></a>
</p>

---

## Overview

**CipherRun** is a comprehensive TLS/SSL security scanner written in Rust. It combines protocol and cipher analysis, vulnerability testing, compliance checks, and certificate transparency monitoring in a single high-performance CLI and API-ready engine.

### Key Features

| Feature | Description |
|---------|-------------|
| **Protocol Coverage** | SSLv2 to TLS 1.3 with full handshake analysis |
| **Vulnerability Tests** | 18+ major TLS CVEs (Heartbleed, ROBOT, POODLE, LOGJAM, etc.) |
| **Compliance Engine** | PCI-DSS, NIST, HIPAA, SOC 2, Mozilla, GDPR |
| **Fingerprinting** | JA3, JA3S, JARM with signature databases |
| **Certificate Analysis** | Chain validation, revocation, EV detection |
| **Monitoring** | 24/7 certificate monitoring with alerts |
| **CT Logs** | Real-time CT log streaming + Bloom deduplication |
| **Database Support** | PostgreSQL/SQLite analytics and history |

Compliance reports are TLS posture checks mapped to selected technical controls. Passing them does not establish certification or full regulatory compliance.

Protocol rules can list `allowed`, `denied` and `required_protocols`: a denied
protocol fails when any backend of a multi-IP target accepts it, every backend
must accept at least one allowed protocol (backends accepting different ones,
such as TLS 1.2 on one and TLS 1.3 on another, pass; a failing backend is
named), and each required protocol must be supported by every backend (an
inconclusive probe does not count).
A denied protocol whose probe was inconclusive is not a pass either: compliance
reports it as a warning (`Unverified Prohibited Protocol`), and a `--policy`
`protocols.prohibited` rule raises it with the rule's action, as it does for
inconclusive vulnerability checks. A required protocol whose probe was
inconclusive still fails `protocols.required`, but says that whether the
server accepts it could not be determined, not that it is unsupported.
Vulnerability checks a target that stopped answering left unrun (status
`not_executed`) are not a pass of the known-vulnerability requirements either:
compliance reports them as a warning (`Vulnerability Checks Not Executed`,
naming them), and `--policy` counts them in `vulnerabilities.inconclusive`.
When the vulnerability phase ran no check at all (the target stopped answering
in an earlier phase), compliance gives the same warning and a `--policy`
`vulnerabilities` section is `vulnerabilities.not_evaluated`.
Cipher rules likewise need the suites: when a protocol the server accepts has
no enumerated suite (every probe failed, or the cipher phase did not run),
compliance cipher and required forward-secrecy rules fail with `Cipher Suites Not
Enumerated` and `--policy` cipher rules raise `ciphers.enumeration` with the
rule's action; failed probes next to accepted suites are a warning
(`Cipher Enumeration Incomplete`, or `ciphers.enumeration` as `WARN`).
NIST SP 800-52r2 requires both TLS 1.2 and TLS 1.3, and FIPS PQC requires TLS 1.3.
Forward secrecy is a warning, not a failure, where the source only recommends
it (rule `ForwardSecrecy` with `preferred: true`): NIST SP 800-52r2 (NIST-3.2;
section 3.3.1.1 says to prefer ephemeral keys and lists static (EC)DH and, for
a transition period, RSA key transport suites), HIPAA, GDPR and SOC 2.
`required: true` keeps the failure for packs that mandate it.
A requirement's status comes from its violations (High or Critical fails,
Medium or lower warns), so every bundled requirement declares the severity its
source's obligation gives it: a mandatory ("shall") requirement is High or
Critical and has a rule that fails it, and a recommendation ("should") is
Medium or lower and can only warn. AEAD suites are a recommendation in SOC 2
(SOC2-CC6.8), GDPR (GDPR-32-1-integrity) and HIPAA (integrity controls), and
SOC2-CC7.2 is High: an invalid or expired certificate fails it, upcoming
expiry only warns.
HIPAA applies the NIST SP 800-52r2 cipher suite allow-list
(HIPAA-164.312-e-2-ii-cipher-suites), since HHS guidance (74 FR 42740) treats data in motion
as encrypted when it complies with SP 800-52; a requirement reuses another
bundled requirement's rules with `rules_from: {framework: nist-sp800-52r2,
requirement: NIST-3.3.1}` (resolved at load time from the same on-disk or
embedded copy `--compliance` would load; chained references are rejected).
PCI DSS v4.0.1 likewise only requires "strong cryptography" (Requirement 4.2.1
and the glossary: industry-accepted algorithms with at least 112 bits of
effective strength), so its forward-secrecy and AEAD checks are warnings.
Requirement 4.2.1 also requires certificates confirmed "not expired or
revoked", so `PCI-4.2.1-certificates` sets `require_revocation_check`: a
revoked certificate fails it, while a status the scan could not confirm
(`--phone-out` not given, OCSP "unknown", a lookup error) is a
warning (`Missing Revocation Status` / `Unverified Revocation Status`), as in
every pack using that rule. A `--policy` `require_revocation_check` rule makes
the same distinction with the rule's action, as for inconclusive vulnerability
checks: `certificates.require_revocation_check` for a revoked certificate,
`certificates.revocation_unverified` for an unconfirmed or not looked-up
status and `certificates.revocation_missing` when there is no certificate
to check.
PCI requirement IDs follow PCI DSS v4.0.1 numbering. They are part of the
compliance JSON/CSV/HTML output (`requirement_id`) and changed in 2026.12.2 of
the pack; the old IDs map as follows: `PCI-4.2.1` -> `PCI-4.2.1-protocols`,
`PCI-4.2.2` -> `PCI-4.2.1-ciphers`, `PCI-4.2.3` ->
`PCI-4.2.1-forward-secrecy` (now a Medium warning), `PCI-4.2.4` ->
`PCI-4.2.1-key-strength`, `PCI-4.2.5` -> `PCI-4.2.1-signatures`, `PCI-4.2.6`
-> `PCI-4.2.1-certificates`, `PCI-4.2.7` -> `PCI-4.2.1-aead`, `PCI-4.2.8` ->
`PCI-6.3.3`. The same checks support Requirements 2.2.7 (encrypted
administrative access) and 8.3.2 (authentication factors in transit) when the
endpoint carries that traffic.
HIPAA requirement IDs follow the paragraphs of 45 CFR 164.312: (e)(1)
transmission security for the protocol and server certificate checks,
(e)(2)(i) integrity controls for AEAD and (e)(2)(ii) encryption for the cipher
suite checks; known vulnerabilities stay under the 164.308(a)(8) evaluation
standard. They changed in 2026.12.4 of the pack, and no old ID is reused:
`HIPAA-164.312-e-1` -> `HIPAA-164.312-e-1-protocols`, `HIPAA-164.312-b` ->
`HIPAA-164.312-e-1-certificates`, `HIPAA-164.312-a-2-iv` ->
`HIPAA-164.312-e-1-key-strength`, `HIPAA-164.312-c-1` ->
`HIPAA-164.312-e-1-signatures`, `HIPAA-164.312-e-2` ->
`HIPAA-164.312-e-2-i-aead`, `HIPAA-164.312-e-2-ii` ->
`HIPAA-164.312-e-2-ii-cipher-suites`, `HIPAA-164.312-a-1` ->
`HIPAA-164.312-e-2-ii-weak-ciphers`, `HIPAA-164.312-e-2-i` ->
`HIPAA-164.312-e-2-ii-forward-secrecy`; `HIPAA-164.308-a-8` is unchanged.
Every bundled NULL-cipher prohibition also covers the TLS 1.3 integrity-only
suites `TLS_SHA256_SHA256` and `TLS_SHA384_SHA384` (RFC 9150), which
authenticate records but encrypt nothing.
Anonymous suites (`TLS_DH_anon_*`, `TLS_ECDH_anon_*`) fail PCI-4.2.1-ciphers,
GDPR-32-1-b and SOC2-CC6.7 (and the NIST, HIPAA and Mozilla allow-lists):
they send no certificate, so the certificate checks never see the server any
active attacker can impersonate.
IDEA suites (`TLS_RSA_WITH_IDEA_CBC_SHA`) fail every weak-cipher deny-list
that names 3DES (PCI-4.2.1-ciphers, GDPR-32-1-b, SOC2-CC6.7,
HIPAA-164.312-e-2-ii-weak-ciphers, NIST-3.4, MOZ-INT-2): like 3DES they use
64-bit blocks, open to SWEET32 (CVE-2016-2183).
A DH group below 2048 bits (the measured `dh_group`) fails rule type
`DhGroupSize` (`min_dh_bits: 2048`) in PCI-4.2.1-dh-parameters (strong
cryptography, 112 bits), NIST-3.3.1 (SP 800-52r2 section 3.3.1: each
ephemeral key pair has at least 112 bits of security) and so the HIPAA cipher
suite requirement, SP131A-1.4 and MOZ-INT-11 (Mozilla `dh_param_size` 2048);
a group the scan could not measure is a warning. A 1024-bit group of the
server's own is weak DH, not Logjam, so these requirements, not the known
vulnerability ones, judge it.
FIPS PQC (FIPS-PQC-2.2, rule type `KeyExchangeGroup` with `required_groups`)
also requires an ML-KEM group (X25519MLKEM768, SecP256r1MLKEM768,
SecP384r1MLKEM1024 or pure MLKEM512/768/1024); the pre-standard
X25519Kyber768Draft00 does not count, and a scan whose groups were not
enumerated (`--no-groups`) fails it. On a multi-IP target every backend must
accept an ML-KEM group; findings name the backend ("Backend <ip>: ").
Certificate key-size and signature-algorithm rules (and the matching `--policy`
certificate rules) judge the leaf and every intermediate on the issuance path,
so a SHA-1 or short-key intermediate fails them; the self-signed root is not
judged, since its signature is never verified. On a multi-IP target the
certificate rules of compliance and `--policy` (key size, signature, validity,
hostname, revocation, expiry, SAN) also judge every other chain a backend
served, not only the one most backends serve; a finding only that chain has is
prefixed `Backend <ip>:`. Cipher-suite findings (denied or non-allowed suites,
forward secrecy, AEAD, minimum strength, `--policy` prohibited patterns) end
with `on backend <ip>, ...` when only some backends offer the suites, in every
report format. Suites a server must offer (`--policy` `required_patterns`,
compliance preferred suites such as AEAD) are judged on each backend, so one
backend lacking them is reported as `Backend <ip>: ...`.
With `--mx`, every MX host is such a backend (and each address of an MX host
with several), named `Backend <mx host>:` or `Backend <mx host> (<ip>):`, so a
domain whose MX hosts each accept an allowed protocol passes, and an expired
certificate or missing protocol on one MX host fails.

The Mozilla profiles follow Server Side TLS guidelines 6.0
(ssl-config.mozilla.org/guidelines/6.0.json): `mozilla-intermediate` accepts
only the six ECDHE AES-GCM/ChaCha20-Poly1305 TLS 1.2 suites and the three
TLS 1.3 suites it lists, so CBC, DHE and static RSA suites fail MOZ-INT-2.
Their certificate fields are judged on the server certificate only, as the
guidelines define them: `certificate_types` and `certificate_curves` (rule
`CertificateKeyType` with `allowed` key types and `allowed_curves`) require an
ECDSA key on P-256 or P-384 for `mozilla-modern` (MOZ-MODERN-8; an RSA key
fails) and an ECDSA (P-256/P-384) or RSA key for `mozilla-intermediate`
(MOZ-INT-10); `certificate_signatures` (a `SignatureAlgorithm` rule with
`leaf_only: true`) lists ecdsa-with-SHA256/384/512 for modern, plus
sha256WithRSAEncryption for intermediate, and a leaf signature outside it fails
(the rule sets `not_allowed_severity: high`; without it, a signature outside a
`SignatureAlgorithm` allow-list is a Medium warning). An RSA-signed intermediate above an ECDSA-signed leaf therefore meets
the modern profile; MD5 and SHA-1 still fail anywhere on the path.
`CertificateKeyType` also takes `denied` key types (High): `nist-sp800-131a`
fails a DSA server key at any size (SP131A-1.3), since FIPS 186-5 no longer
approves DSA for signature generation and SP 800-131A Rev. 3 retires it.

Compliance rule packs are always the copies built into the binary. A
`data/compliance/` directory in the working directory is never read, so the
directory CipherRun runs from (an old checkout, a shared folder) cannot change
a verdict.
Each pack's `version` (JSON `framework.version`, API `framework_version`,
the `Version:` line of the terminal and HTML reports) is the edition of its
source: PCI DSS `4.0.1`, NIST SP 800-52 `Rev. 2`, NIST SP 800-131A `Rev. 3
Initial Public Draft`, HIPAA `45 CFR 164.312, as amended`, GDPR `Regulation
(EU) 2016/679`, SOC 2 `2017 Trust Services Criteria (revised points of focus,
2022)`, FIPS PQC `FIPS 203 and FIPS 204 (August 2024)` and Mozilla `6.0`.

NIST SP 800-52r2 compliance (NIST-3.3.1) accepts only the cipher suites the
document lists in Section 3.3.1 and Appendices C and D, all AES-based ("cipher
suites that do not appear ... shall not be used"): ChaCha20-Poly1305 (TLS 1.3
included), Camellia, ARIA and SEED suites fail it.

`--policy` files are validated strictly, like `kubectl --validate=strict`: an
unknown key at any level (a misspelled `min_keysize`, an exception's `domian`)
or a key placed next to the top-level `policy:` wrapper is rejected with the
field's name instead of being ignored. Every policy error names the file:
YAML syntax errors give the line and column, field errors give the field's
path (``field `protocols.prohibitd` ``) and, in an `extends` chain, the parent
file that sets it, and an empty file is reported as empty.

The API (`--api-config`), database (`--db-config`) and monitor
(`--monitor-config`, `--ct-monitor-config`) TOML files follow the same rule, as
Prometheus and Alertmanager do for their configuration: an unknown key or
section (`worker_allowed_cidr`, `[retentoin]`, `[monitor.alerts.slak]`) stops
the program with an error naming the file and the key, instead of leaving the
setting it meant at its default. The files written by `--api-config-example`
and `--db-config-example` and `examples/monitor.toml` load unchanged.

A policy that `extends` another is deep-merged over it, like Helm values:
sections merge field by field, so a child that sets only
`certificates.min_key_size` keeps the parent's other certificate rules and its
`action`; a list (`prohibited`, `prohibited_patterns`, ...) in the child
replaces the parent's list, and `null` clears an inherited field. `exceptions`
accumulate: the parent's waivers stay and the child's are added. Cycles and
chains deeper than 32 documents are rejected.

When no certificate chain could be retrieved, a policy with a `certificates`
section reports `certificates.missing` with that section's `action` (FAIL,
WARN or INFO), like its other certificate rules.

---

## Installation

### From Source

Requires Rust 1.100 or newer. The Python SDK requires Python 3.12 or newer; CI tests the active minimum (3.12) and newest active release (3.15), using the latest patch release for each. Rust CI uses the `stable` channel, currently Rust 1.100.1 (eol-cli, 2026-12-02). CI follows GitHub's `*-latest` runner aliases (currently Ubuntu 26.04, Windows Server 2025 with Visual Studio 2026, and macOS 26); release builds keep explicit OS baselines where compatibility requires them.

```bash
git clone https://github.com/seifreed/cipherrun.git
cd cipherrun
cargo build --release
./target/release/cipherrun --help
```

Export the versioned scan-result contract with `cipherrun schema --output
scan-results.schema.json` (an existing file is kept unless `--overwrite` is
given, as for `remediate --output`); the repository copy is maintained at
`docs/scan-results.schema.json`. It describes one scan result: the `--json`
file of `--mx` (`scan_type: mx_records`) and of mass scans (`--file`, `--asn`,
`--cidr`; `scan_type: mass_scan`) is an envelope whose `results[].scan_results`
(MX) or `results[].results` (mass) entries follow the schema.

In `--json` output (and in each result of the `--mx`, mass-scan and
`--scan-all-ips` JSON collections, in `--sarif` result properties and in the API's
`GET /api/v1/scan/{id}/results`) every finding's `evidence` names the `port`
and `sni` it was observed on; per-address results (`scanned_ips[].results`,
`ip_results[].results`) also name their address in `affected_ip`. A scan that used one
address (`--ip`, `--first-ip-only`, or a host resolving to one address)
records it in `scanned_ip` and fills each finding's `evidence.affected_ip`
with it. A multi-IP scan lists every address
in `scanned_ips` and leaves `affected_ip` null on the aggregated findings,
because a finding may come from any of them (`--json-multi-ip` attributes
findings per address). Behind a `socks5h://` proxy without `--ip` the proxy
picks the address, so neither is recorded. `sni_used` (and `evidence.sni`) is the name sent in the
handshake, `--sni-name` when given; a multi-IP scan reports it when every
address was scanned with the same name.
`starttls_protocol` names the plaintext negotiation the scan went through, by
its `-t` name (`smtp`, `imap`, `xmpp-server`, `postgres`, `rdp` also for a
target on port 3389, ...), and is absent for direct TLS; the terminal summary
(`STARTTLS:`), the CSV summary's `STARTTLS` column, the HTML header, XML
`<starttls_protocol>`, SARIF `runs[].properties.starttls_protocol` and the
JUnit suite `<properties>` carry it too.

A multi-IP scan merges client simulations, TLS intolerance and ALPN
worst-case instead of dropping them when the addresses differ: a simulated
client fails if it fails on any address (its `error` names that address), an
intolerance check is `true` if any address is intolerant, and ALPN keeps only
the protocols, HTTP/2 and HTTP/3 support every address offers, with one
`details` line per address when they differ. A section an address did not
report makes the merged one inconclusive. Each such difference is also listed
in `scan_metadata.inconsistencies` (types `ClientSimulation` and
`Intolerance`, with `details.Values` giving each address's result; ALPN keeps
its `Alpn` entry). Per protocol, the heartbeat extension counts as enabled
and secure renegotiation and session resumption as missing when any address
says so (`null` only when an address did not measure it and none is worse);
heartbeat and secure renegotiation differences are listed as
`ProtocolFeature` inconsistencies. Signature schemes are united (a scheme any
address accepts, such as SHA-1 or MD5, is shown as accepted) and client
certificate CAs are united, with client authentication counted as requested
when any address requests it; both are inconclusive when an address did not
report them, and differences are listed as `SignatureAlgorithms` and
`ClientCas` inconsistencies. CDN and load balancer detection keep every
address's evidence (CDN or load balancer when any address shows one, every
provider named, indicators prefixed with their address when addresses
differ). JA3S and JARM stay empty in the aggregate when addresses differ;
each address's value is listed in a `Fingerprints` inconsistency.

Vulnerability verdicts of a multi-IP scan (and of the MX hosts of `--mx`)
are the worst address's: confirmed vulnerable, then potential exposure (the
prerequisites were observed, as for Lucky13 on CBC suites or 0-RTT accepted),
then inconclusive, then not vulnerable. A potential exposure on one address is
not cancelled by a clean result on another. When the addresses (or MX hosts)
disagree about a check, each part of its details names the one it came from
(`192.0.2.1: Not run: the target stopped answering during the scan;
192.0.2.2: Not vulnerable - ...`).

HTTP security headers of a multi-IP scan are merged worst-case too, instead
of being dropped when the addresses differ: the address with the lowest
Observatory score supplies the score, grade, per-test results, raw headers
and redirect chain (ties go to the lowest address), header issues of every
address are kept (prefixed with the address when not all share them), and
HSTS is the shortest max-age any address serves (none if one sends no HSTS
or its headers were not collected), the policy the A+ bonus is graded on.
An address whose headers were not collected is named in an issue. Each
differing grade, Observatory test result and redirect chain is listed per
address as an `HttpHeaders` inconsistency.

The terminal, CSV and HTML reports of a multi-IP scan list every address with its grade
and score (or the error that stopped its scan) in a "Scanned Addresses" table
and the differences between addresses in "Address Inconsistencies" (type,
severity, addresses and what each address answered); XML carries them as
`<scanned_addresses>` (`ip`, then `grade` and `score` or `error`) and
`<inconsistencies>`. JSON has both as `scanned_ips` and
`inconsistencies`. A `Certificates` inconsistency gives each address's chain
as the SHA-256 fingerprints of its certificates, leaf first, joined by ` > `.
A protocol only some addresses offer is as severe as the SSL Labs grade cap
it puts on the addresses with the weaker setting: SSL 2.0 critical (F), SSL
3.0 high (C), TLS 1.0/1.1 medium (B), and TLS 1.2 or 1.3 missing low (TLS 1.3
caps only at A-). Differing cipher suites take the severity of the weakest
suite only some addresses offer (NULL/anonymous/export critical, DES/RC2/RC4
high, 3DES/IDEA medium, otherwise low), and differing grades that of the worst
grade (F/T/M critical, C-E high, B or Unverified medium, A+/A/A- low).

The default scan reports client authentication as testssl.sh does
(`clientAuth`): `none` (no CertificateRequest), `optional` (the server asks
for a certificate but completes a handshake without one) or `required` (it
ends a handshake without one with a fatal alert; in TLS 1.3 that alert comes
after the client's Finished, so the probe waits up to 2 s for it, and a TLS
1.3 server that closes or resets the connection there instead has no verdict).
JSON keeps it in `advanced.client_cas.client_auth` (absent when the server asks
but the probe could not tell, which the terminal shows as "requested (whether a client
certificate is required is unknown)"); `requires_client_auth` stays true for
any request. A `required` server marks every client simulation it answered
with `client_certificate_required: true`, shown as "Client certificate
required" instead of a plain success, since a client without a certificate
cannot finish the handshake. A server that completes the handshake and refuses
at the HTTP layer instead (nginx `ssl_verify_client on` answers with a 400
page) is `optional` at the TLS layer, as in testssl.sh. A multi-IP scan
reports the strictest mode.

Client certificate CAs (`--show-client-cas`, also in the default scan) are reported by their decoded
names in RFC 4514 form (`CN=Example CA,O=Example,C=US`) in every output
format; a name that is not a valid X.501 Name falls back to its DER in hex
and logs a `client_cas.dn.undecodable` warning. A multi-IP scan unites the
CAs by that decoded name. TLS 1.0/1.1 servers are read too: their
CertificateRequest has no signature algorithms field (RFC 4346 §7.4.4).
Control characters in names the server or certificate issuer chooses
(certificate subject and issuer, SANs, client CA names and the names of
certificates streamed by `--ct-logs`) are
written as RFC 4514 hex pairs of their UTF-8 bytes in every output format
(ESC becomes `\1B`, as OpenSSL prints it), so a hostile certificate cannot
send escape sequences to the terminal a report is printed on. AIA, OCSP and
CRL distribution point URLs carrying control characters are reported in their
percent-encoded URL form, the URL that is actually requested (ESC becomes
`%1B`).
HTTP response header values with obs-text bytes that decode to C1 control
characters (such as `C2 9B`, CSI) show them as hex pairs too.
The probe offers RSA, ECDSA and DSS cipher suites in a TLS 1.2 ClientHello
and reads the plaintext CertificateRequest; when the server answers that
hello with an alert or only speaks TLS 1.3 (where the request is encrypted),
it falls back to an OpenSSL handshake that records the requested CA names
without sending a certificate. "Not required" is reported only when a
handshake got past the point where a CertificateRequest would appear;
otherwise the result is inconclusive.

`--json-multi-ip FILE` writes that per-address report. Every resolved address
is scanned by default, so it needs no `--test-all-ips`; it is refused with
`--first-ip-only` or `--ip`, and on a host that resolves to one address it is
skipped with a `scan.export.skipped` warning. Its `aggregated.grade` is the
`[grade, score]` of the weakest address, or `null` when the scan computed no
rating (for example `-p` alone or `--disable-rating`).

The workspace also publishes `cipherrun-core`, a dependency-light crate with
the stable finding status, detection method, vulnerability identifiers, and
structured evidence contracts. It can be used without compiling the CLI, API,
database, or monitoring modules.

It also publishes `cipherrun-protocol`, which exposes the dependency-light
TLS/SSL protocol version and negotiation-result contracts independently of the
scanner implementation.

The `cipherrun-policy` crate provides the versioned policy-definition contracts
without pulling in the evaluator, database, or API server.

The `cipherrun-data` crate provides dependency-light rule-pack metadata
contracts without pulling in the compliance loader or scanner runtime.

The `cipherrun-probes` crate provides dependency-light probe status contracts
without pulling in the scanner networking runtime.

The `cipherrun-cli` crate provides stable process exit-code contracts for
integrations without pulling in the command router.

The `cipherrun-server` crate provides stable permission and job-backend
contracts without pulling in Axum, SQLx, or the scan executor.

The `cipherrun-worker` crate is a standalone worker binary that reuses the
main package's durable queue and scan executor.

Certificate Transparency streaming is enabled by default and can be removed
from a reduced build with `--no-default-features`; `monitoring` depends on
the `ct` feature because CT discovery feeds the monitor sink.
CT log-list loading is tested with loopback HTTP responses and injected DNS
outcomes, so public/private filtering, empty resolutions, truncated and oversized
responses, transport failures, unknown source IDs, and malformed-list errors need
no external service. IP literals are rejected before DNS resolution, avoiding a
redundant private-IP branch in the resolver.
Streamer initialization is also covered with loopback source lists for both usable
and empty inventories; source delivery covers valid entries, JSON output, sink-error
redaction, and closed output channels without contacting external CT services. The public constructor is tested
to reject invalid polling configuration before it attempts network access, and the
shutdown method is verified to signal active source tasks.

The HTTP API stack is enabled by the `api` feature (included by default). A
reduced CLI/library build can disable it with `--no-default-features`; API
server and OpenAPI commands then return an explicit configuration error and
the Axum/Tower/utoipa dependencies are omitted.

The standalone PQC configuration scanners are enabled by the `pqc` feature;
readiness scoring and the migration roadmap remain part of the core
scan-result contract.

Whenever PQC readiness is assessed (`--pq-readiness`, `--full`), the scan also
reports a PQC migration roadmap built from the final result (for a multi-IP or
`--mx` scan, the aggregate): prioritised steps with a phase (1-4), priority,
timeline and action, such as disabling SSLv2/SSLv3 or TLS 1.0/1.1, deploying
X25519MLKEM768 when measured groups show no post-quantum group, rescanning with
`--show-groups` when groups were not measured, enabling TLS 1.3 (or confirming
it when its probe was inconclusive), raising an RSA key below 3072 bits, and
the hybrid and pure ML-DSA certificate phases. It is printed as "PQC migration
roadmap" after the PQC recommendations in the terminal, is
`pqc_readiness.migration_roadmap` in JSON and XML, and a "PQC Migration
Roadmap" table in HTML and CSV; it is absent when readiness was not assessed.

Key exchange groups (`--show-groups`) are probed one at a time with OpenSSL.
Over TLS 1.2 a curve or post-quantum group is offered with ECDHE suites only,
and an ffdhe group with DHE suites only and counts only when the server's DH
prime is that RFC 7919 group: a server falling back to its own DH parameters
does not support the offered group.
When no elliptic curve completes an OpenSSL handshake, the curves are found
with raw TLS 1.0-1.2 ClientHellos instead (first address only), as sslscan
does: every ECDHE suite is offered (RC4, 3DES and NULL included, which the
linked OpenSSL cannot offer) with the remaining curves plus the ones already
found, the curve named in the ServerKeyExchange is recorded and dropped, and
the offer repeats; when the server picks a curve already found, that curve
is left out of the next offer. This covers servers whose only ECDHE suites
are RC4 or 3DES and servers that need their certificate's curve offered
alongside the ECDHE curve (ecc384.badssl.com lists secp256r1 only). When
OpenSSL proved some curves, the curves it saw refused are checked the same
way beside the proven ones: an OpenSSL TLS 1.2 server with an ECDSA P-256
certificate refuses x25519, P-384, P-521 or x448 offered alone, yet
negotiates each when P-256 is offered too, as every real client does; a raw
probe that fails there leaves the refusals as they were. A ServerHello that
selects a suite outside that ECDHE-only offer (DHE, RSA key transport, or an
ECDHE suite not offered) is a protocol violation, not a refusal: discovery
stops there and the details say some group probes were inconclusive, so the
list may be incomplete.
The pre-standard X25519Kyber768Draft00 (0x6399), which OpenSSL 3.5 cannot
offer, is probed with a raw ClientHello offering only that group (first
address only); when it is accepted, PQC readiness recommends disabling it in
favour of X25519MLKEM768. The same raw probe covers every other post-quantum
group the linked OpenSSL cannot offer, such as all ML-KEM groups in a reduced
build against a system OpenSSL older than 3.5.
The TLS 1.3 protocol probe lists X25519MLKEM768, SecP256r1MLKEM768 and pure
ML-KEM-768/1024 after the classical groups (key share for x25519 only), so a
server that accepts only a post-quantum group answers with a
HelloRetryRequest and is reported as speaking TLS 1.3 instead of "not
supported".
When such a server refuses every TLS 1.3 suite offered with the classical
groups, the TLS 1.3 cipher enumeration is repeated offering the ML-KEM groups
too, and the suite named in its HelloRetryRequest counts as accepted
(RFC 8446 §4.1.4); servers that accept a classical group are enumerated once,
as before. The library `CipherTester::test_all_protocols` and the cipher lists
the vulnerability checks enumerate do the same.
The certificate fetch (with or without `--mtls`) and the OpenSSL handshakes
of the certificate fallback, key-type, delegated-credential, ALPN, resumption,
client-CA, renegotiation and vulnerability probes also offer SecP256r1MLKEM768,
SecP384r1MLKEM1024 and pure ML-KEM-768/1024 after the default groups, so a
server that accepts only ML-KEM-768 (`openssl s_server -groups MLKEM768`) has
its certificate analysed instead of failing the certificate phase. The
GREASE (`--grease`) hellos that offer TLS 1.3 list the same ML-KEM groups after
x25519, P-256 and P-384 (x25519 key share only), so such a server answers
with a HelloRetryRequest and gets a GREASE verdict instead of "baseline
refused". Client simulations and the HTTP header request keep the groups of
the browsers they imitate, which a pure ML-KEM server refuses.

Signature algorithms (`--show-sigs`) are probed one scheme at a time: over
TLS 1.2 from the scheme that signs the ServerKeyExchange, and over TLS 1.3
(RSA PKCS#1 excepted, which TLS 1.3 forbids) by offering a single scheme
through OpenSSL, which aborts unless the server's CertificateVerify uses it.
The TLS 1.3 pass also covers RSA-PSS with PSS keys and ML-DSA-44/65/87, so
TLS 1.3-only servers report the schemes they sign with.
The legacy TLS 1.2 schemes (rsa_pkcs1_md5, SHA-1 and SHA-224 for RSA, DSA
and ECDSA, and DSA with SHA-256/384/512, deprecated by RFC 9155) are probed
over TLS 1.2 too, as sslscan does.

The PQC readiness section (`--pq-readiness`, also in `--full`) scores key
exchange only from a group enumeration that measured something: when every
group probe failed in transport (`measured: false`), it reports post-quantum
key exchange support as unknown instead of claiming no post-quantum group and
an HNDL risk; the CSV and HTML summary then show HNDL risk, quantum-vulnerable
only and PQ-safe groups as "Unknown (key exchange groups not measured)".
The certificate counts as post-quantum only when the leaf key (which signs the
CertificateVerify) is ML-DSA, SLH-DSA or composite ML-DSA and every signature a
client verifies (leaf and intermediates; a self-signed root's own signature is
not) is post-quantum: an ECDSA leaf issued by an ML-DSA CA still authenticates
with ECDSA, and an ML-DSA leaf signed by an ECDSA CA can be impersonated by
forging that signature, which the recommendation names.
It includes an ML-DSA certificate-chain size projection computed offline from the chain the
server sent: every classical key and signature is replaced by ML-DSA (FIPS 204)
at the matching NIST category (RSA-2048/P-256/Ed25519 to ML-DSA-44,
RSA-3072..7679/P-384 to ML-DSA-65, RSA-7680+/P-521/Ed448 to ML-DSA-87; each
signature at its issuer's level, inferred from the signature when the issuer was
not sent; each SCT embedded in a certificate gets an ML-DSA-44 log signature,
the category of today's P-256 and RSA-2048 CT log keys), with DER lengths
recomputed. Keys that are already post-quantum (ML-DSA, SLH-DSA (FIPS 205),
composite ML-DSA) are kept, and an ML-DSA or SLH-DSA leaf's own signature size
is its CertificateVerify. It reports current vs projected chain
bytes, the CertificateVerify signature, the TLS 1.3 Certificate +
CertificateVerify message bytes, the increase, and whether those cross the TCP
initial congestion window (14,600 B, RFC 6928) or the QUIC anti-amplification
limit (3,600 B, RFC 9000 §8.1); a leaf that already uses ML-DSA or a composite
key is kept as is and flagged. It is an estimate of the authentication bytes
only (ServerHello, EncryptedExtensions, Finished and record/packet overhead are
not counted) and it does not model certificate compression or SCTs and OCSP
responses delivered in TLS extensions.

Servers that authenticate only with an ML-DSA certificate (TLS 1.3, e.g.
OpenSSL 3.5+ with an ML-DSA-65 key) are detected: the TLS 1.3, cipher,
certificate, HTTP-header, JA3S and PQ ClientHello probes offer the ML-DSA
signature schemes (0x0904-0x0906) after the classical ones. Client simulations
offer each client's own signature_algorithms list from its captured
ClientHello, so they fail against such a server, and browsers fail against an
Ed25519-only server, as the real clients would. Certificates name the NIST post-quantum algorithms
(`ML-DSA-65`, `SLH-DSA-SHA2-128s`, `HASH-ML-DSA-87-WITH-SHA512`, `ML-KEM-768`)
and the composite ML-DSA ones (`MLDSA44-RSA2048-PSS-SHA256` to
`MLDSA87-ECDSA-P521-SHA512`, RFC 10073) instead of their numeric OIDs. A
certificate whose key OpenSSL cannot decode (composite, GOST, an unknown OID)
no longer fails the certificate phase.

The same section also tests large post-quantum ClientHello tolerance, as
almond.org does. Three raw handshakes are sent on fresh connections: a
classical TLS 1.3 baseline (X25519 key share; X25519MLKEM768,
SecP256r1MLKEM768, SecP384r1MLKEM1024 and pure ML-KEM-512/768/1024 listed
after the classical groups without a share, so a server accepting only a
hybrid or pure ML-KEM answers it with a HelloRetryRequest), an 1800-byte
ClientHello with X25519MLKEM768 + X25519 key shares (past a 1460-byte TCP
MSS; the other groups listed after them) in one TLS record, and the same handshake message split across two TLS records (RFC 8446
§5.1). Each reply is classified as ServerHello/HelloRetryRequest, alert,
timeout, reset or close. The verdict is `tolerant`, `intolerant` (the large
single-record hello fails while the baseline succeeds before and after it:
post-quantum browsers cannot connect; the PQC score drops by 20 points),
`fragmentation_intolerant` (only the two-record form fails; a recommendation,
no score change, because mainstream clients send one record) or `inconclusive`
(the baseline failed or became unstable). It honours `--sni-name`, STARTTLS,
`--proxy` and the connect/socket timeouts. Every resolved address is probed:
a multi-IP scan already runs one scan per address (up to 4 at a time, one
at a time for STARTTLS targets or a backend that throttles the client, each
probe with the connect/socket timeouts), each scan probes only its own address,
and the results are merged conservatively, so a load balancer with one
intolerant backend is reported `intolerant` overall. The merged verdict is the
most severe one any address gave (`intolerant`, then
`fragmentation_intolerant`, then `tolerant`); it is `inconclusive` only when
no address gave a clean answer. The details name the addresses of each
verdict, the terminal prints one line per address, and JSON lists them in
`client_hello_tolerance.addresses` (sorted by address; a single-address result
carries `address` instead). The 20-point penalty applies once, to the merged
verdict. `--first-ip-only`, `--ip` and `-4`/`-6` limit the probed addresses
like the rest of the scan; behind `--proxy` each address is reached through
the proxy (HTTP CONNECT to the IP), so the result is the proxy's path to it. A
failure can come from the server or from any middlebox on the path from the
scanning host; the probes stop at the ServerHello and do not finish the
handshake.

The same section also reports the group the server negotiates with a modern
client (`pqc_readiness.negotiated_group` in JSON). Key exchange group
enumeration offers one group per handshake, so it shows which groups the server
accepts, not which one a real client ends up with. This probe sends one TLS 1.3
ClientHello offering OpenSSL 3.5's built-in default groups in OpenSSL's order
(`TLS_DEFAULT_GROUP_LIST` in `ssl/t1_lib.c`: X25519MLKEM768, x25519,
secp256r1, x448, secp384r1, secp521r1, ffdhe2048, ffdhe3072, with
X25519MLKEM768 and x25519 key shares), which is what Postfix, Exim, curl and
other clients linked against OpenSSL 3.5+ send unless they configure their own
groups, and reports the group in the ServerHello key_share, or the group a
HelloRetryRequest asks for (shown as "after HelloRetryRequest"). The profile is
`openssl-3.5-default`. Only the groups and key shares follow OpenSSL; the cipher
suites and other extensions are CipherRun's. A TLS 1.2 ServerHello carries no
key_share, so the probe reads on through the Certificate to the
ServerKeyExchange and reports the ECDHE named curve (RFC 8422), `ffdheN` for an
RFC 7919 prime or `DHE p=N bits` for any other prime, marked "TLS 1.2
ServerKeyExchange" (`via: server_key_exchange`, `post_quantum: false`: TLS 1.2
has no post-quantum key exchange); RSA key transport is shown as "no ephemeral
group". When the server accepts a post-quantum group
but picks a classical one for this client, a recommendation says its group
preference overrides the client's; the score does not change. The probe honours
`--sni-name`, STARTTLS, `--proxy` and the connect/socket timeouts, and stops
at the ServerHello (TLS 1.3) or the ServerKeyExchange (TLS 1.2). Each
per-address scan probes its own address; the aggregated multi-IP result keeps
every address's group in `addresses` (sorted by address, one terminal line
each) and is conservative overall: it shows the group of an address that
negotiates a classical group if any does (listed in `classical_addresses` and
in the recommendation), else of one whose group is unknown, labelled with how
many addresses share it, e.g. `x25519 (1 of 2 addresses)`.

A second probe answers whether the server insists on post-quantum key exchange
(`pqc_readiness.server_group_preference` in JSON, "Server group preference" in
the terminal and the HTML/CSV PQC table). It sends a TLS 1.3 ClientHello that
lists x25519 before X25519MLKEM768 and carries only an x25519 key share
(profile `classical-first`). A server that group enumeration found does not
accept x25519 would have to ask for another group whatever it prefers, so it is
probed instead with the first of P-256, P-384, P-521 and x448 that it accepts,
listed before SecP256r1MLKEM768, X25519MLKEM768 and SecP384r1MLKEM1024 (the
hybrid that pairs with it first) with a key share for that group only (profile
`classical-first-secp256r1`, `-secp384r1`, `-secp521r1` or `-x448`;
microsoft.com, for example, gets `classical-first-secp256r1`). Verdicts:
`insists_on_pq` (the server asks for a hybrid with a HelloRetryRequest anyway),
`follows_client` (the server answers with the classical group listed first
although it accepts an offered hybrid, from group enumeration or the
negotiation probe above), `classical_only` (classical in both probes),
`not_applicable` (TLS 1.2 reply) and `inconclusive` (alert, no reply, hybrid
support unknown, or a HelloRetryRequest from a server that rejects x25519 and
accepts none of those classical groups). Only `follows_client` adds a
recommendation (prefer the hybrid on the server even when the client lists a
classical group first); the score does not change. With `insists_on_pq` the HNDL finding
no longer tells you to prefer the hybrid group: it says the server already does
and that the remaining exposure is clients without post-quantum support (a
multi-IP verdict that is not `insists_on_pq` restores the generic advice). A multi-IP result keeps every
address's verdict in `addresses` and shows the least post-quantum one
overall (`follows_client` beats `insists_on_pq`), naming the addresses that
follow the client in `follows_client_addresses`. This is the same question as
almond.org's "Server insists on PQ" / "Follows the client"; it describes the
server's choice for this one client offer, not for every client.

The same section also reports the DNSSEC posture of the scanned hostname's zone
(`pqc_readiness.dnssec` in JSON). CipherRun walks up from the hostname with SOA
queries to the zone apex, reads DS (from the parent) and DNSKEY through the
configured resolver (`--resolvers`, otherwise the system resolver), and has
hickory validate the chain of trust from the root trust anchor. It reports
`signed`, `unsigned`, `dnskey_without_ds`, `ds_without_dnskey`, `inconclusive`
(lookups failed) or `not_applicable` (IP target); the validation verdict
(`secure`/`insecure`/`bogus`/`indeterminate`); the DNSSEC algorithms (RFC 8624
numbers) with key sizes and key roles; and findings. Every standardised DNSSEC
algorithm (RSA, ECDSA, EdDSA) is quantum-vulnerable and no post-quantum DNSSEC
algorithm is standardised yet, so a signed zone is reported as quantum-vulnerable
with no migration target; SHA-1 algorithms (5, 7) and SHA-1 DS digests are
flagged as weak today; an unsigned zone is flagged for having no origin
authentication at all. A resolver that strips DNSSEC signatures (common on home
routers and hotspots) is detected by also validating the root zone; the verdict
is then `indeterminate`, not `bogus` (use `--resolvers 1.1.1.1` to validate).
The DNSSEC result does not change the PQC score. DNSSEC belongs to the hostname,
not to an address, so a multi-IP scan looks the zone up once and every IP (and
the aggregated result) carries the same DNSSEC verdict.

The reduced feature matrix is checked in CI (library, binaries and tests) with
`--no-default-features` alone and with each of `api`, `monitoring`, `ct,pqc`,
`rustls`, `openssl-legacy` and both database backends, plus `--all-features`.
Linux CI also runs PostgreSQL repository and coverage tests against the latest
PostgreSQL image (`postgres:latest`; currently 19.0), matching the newest active
release reported by `eol-cli` and following future major and patch updates.
The PostgreSQL scan-rating comparison tests cover both the configured database
path and the skip path when the optional test URL is absent. An injected fetch-failure
test also verifies errors from the second scan query propagate after the first succeeds.
Database pool tests also cover malformed SQLite connection URIs and directory-path failures,
PostgreSQL zero-pool-size validation, safe reporting for a refused PostgreSQL connection,
and public PostgreSQL pool creation plus health checks against CI's service. SQLite
top-domain reads also reject non-UTF8 names and invalid aggregate timestamps in global
and owner-scoped queries.
Top-domain counts come directly from SQL `COUNT(*)`, whose result is non-negative, so
the repository no longer carries an unreachable negative-aggregate error branch.
The same CI workflow runs weekly so moving Rust, Python, PostgreSQL, and runner
aliases are revalidated even when the repository has no new commits.
`main` runs share a concurrency group: an active run finishes while newer pushes
replace only the pending run, keeping the latest full coverage report queued
without allowing stale runs to build up. Superseded pull-request and other
branch runs are cancelled.

Database backends are explicit features: `db-sqlite` and `db-postgres` are
enabled by default, and a disabled backend is rejected before opening a pool.

TLS provider selection is explicit as well. The default build enables
`rustls` (the ring provider) and `openssl-legacy` (the reproducible vendored
OpenSSL build). Reduced builds may omit either feature: rustls then uses its
default aws-lc-rs provider, while OpenSSL resolves against the system library.

### Using Cargo

```bash
cargo install cipherrun
```

### Releases

Pushing a tag matching the package version, such as `v0.5.0`, runs the release
workflow. It builds platform packages for Linux, Windows, and macOS on x64 and
ARM64, together with SHA-256 checksums, package-manager manifests, and an SBOM.
The x86_64 Linux artifact is built on Ubuntu 24.04 to retain its glibc baseline;
the ARM64 Linux artifact uses the current Ubuntu 26.04 ARM runner.
The workflow requires the repository Actions secret `CARGO_REGISTRY_TOKEN` for
crates.io publication. The production container and provenance attestations are
separate release outputs and must be verified on the individual GitHub release
before being advertised as published.

The 0.5 migration steps are in [docs/migration-0.5.0.md](docs/migration-0.5.0.md),
the 0.4 migration steps are in [docs/migration-0.4.0.md](docs/migration-0.4.0.md),
the supported platforms and versions are in [docs/support-matrix.md](docs/support-matrix.md),
and automation compatibility rules are in [docs/stability-policy.md](docs/stability-policy.md).
The release job generates `cipherrun.rb` and `cipherrun.json` assets from the
checksums for Homebrew (macOS and Linux, x86_64 and aarch64 archives) and
Scoop consumption. The local container signing helper
is `scripts/sign-container.sh`.

The OpenAPI contract can be exported and used to regenerate the Python client:

```bash
cargo run --bin cipherrun-openapi > /tmp/cipherrun-openapi.json
scripts/generate-python-sdk.sh sdk/python
```

The generator also reapplies the SDK's JSON date/time serialization fix to its output.

The contract lists every status an operation can answer: `401` (missing or
invalid key, with its `WWW-Authenticate` challenge) and `429`
(`RateLimitErrorResponse` with `Retry-After` and `X-RateLimit-*` headers) on
every authenticated operation, `403` where the
route needs a `user` or `admin` key, the `400` of an unparsable query string
or path parameter, and the `400` (malformed JSON), `413`, `415` and `422`
rejections of request bodies. Every error, including these extractor
rejections, a non-upgrade request to a WebSocket stream, a path no route
serves (404 `NOT_FOUND`) and a method the path does not support (405
`METHOD_NOT_ALLOWED`, with an `Allow` header), is an `ApiErrorResponse` JSON
body with a stable `error` code (`INVALID_QUERY`, `INVALID_PATH`,
`MALFORMED_JSON`, `PAYLOAD_TOO_LARGE`, `UNSUPPORTED_MEDIA_TYPE`,
`INVALID_BODY`, `INVALID_WEBSOCKET_UPGRADE`). Any answer sent before the
request body was read to its end (a `413`, but also a `401`/`403`, a `429`, a
`415`, or a query rejected before the body is parsed) carries
`Connection: close` (RFC 9112 §9.6): the server does not read the rest of the
body and closes the connection, so keep-alive clients open a new one. `POST
/api/v1/scan` documents its `Idempotency-Key` header and the `409` for a key
reused with a different request. Server-side failures are listed too: `500`
`INTERNAL_ERROR` when a stored scan job cannot be read or the scan behind a
compliance check or policy evaluation fails inside CipherRun, and `503` when
the database or `policy_dir` a route needs is not configured. When that scan
fails because of the target, the target is the upstream server the API acts
for, so the answer is a gateway error (RFC 9110 §15.6.3, §15.6.5): `502` with
`TARGET_DNS_FAILED` (the name does not resolve), `TARGET_UNREACHABLE` (no
address accepted a TCP connection) or `TARGET_HANDSHAKE_FAILED` (connected,
but the TLS or STARTTLS handshake did not complete), and `504`
`TARGET_TIMEOUT` when the target never answered (no connection, or a
connection that never answered the ClientHello or STARTTLS negotiation). The message names only the
target, its resolved addresses and the failure kind. A queued scan's failure
is reported as text in the job status `error` field. `DELETE /api/v1/scan/{id}` answers a `CancelScanResponse`. A request that
conflicts with the scan's current state is `409` (RFC 9110 §15.5.10) with a
stable code: `GET /api/v1/scan/{id}/results` of a queued or running scan is
`SCAN_NOT_COMPLETED`, of a failed one `SCAN_FAILED` and of a cancelled one
`SCAN_CANCELLED`, and cancelling a scan that already finished is
`SCAN_ALREADY_FINISHED`; the Python clients raise `ConflictError` for them and
do not retry. Every
authenticated operation lists both security schemes, `api_key` (`X-API-Key`)
and `bearer` (`Authorization: Bearer`), so a generated client authenticates
with either one (send only one: the server rejects a request carrying both). `tests/openapi_contract.rs` sends unauthenticated,
read-only, user and admin requests to every operation of the production router
and fails on any undocumented status.

The hand-written Python clients (`cipherrun.CipherRunClient` and
`AsyncCipherRunClient`) retry rate-limited requests and failed connection
attempts, and resend after a 5xx answer or a timeout only what is safe to run
twice (RFC 9110 §9.2.2): idempotent methods, and `create_scan`, which always
sends an `Idempotency-Key` (a random UUID unless you pass `idempotency_key=`)
so a retried request cannot queue the same scan twice. Other POSTs, such as
`evaluate_policy`, are not resent: a 502 `TARGET_UNREACHABLE` is reported once
instead of rescanning the dead target.
Their policy methods take `tenant=` for an administrator to address another
tenant's namespace.

### Docker

The default image is the production build: a distroless, non-root runtime containing only CipherRun and the CA bundle.

```bash
docker build -t cipherrun:0.5.0 .
docker run --rm cipherrun:0.5.0 example.com
```

To run the API, generate credentials first: `--serve` without `--api-config` refuses to start (exit 1) and says so on stderr, since it never makes up a key nobody could read. The production Compose binds the API to localhost, drops every capability, and uses a read-only root filesystem; the API configuration is the one writable file, because credential changes are saved to it.

```bash
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" cipherrun:0.5.0 \
    --api-config-example /work/api.toml
export CIPHERRUN_API_CONFIG="$PWD/api.toml" CIPHERRUN_UID="$(id -u)" CIPHERRUN_GID="$(id -g)"
docker compose -f compose.production.yml up -d
curl http://127.0.0.1:8080/health
```

The bootstrap command (also `cipherrun --api-config-example ./api.toml` with a
local install) writes only a SHA-256 credential hash to `api.toml` and
places the one-time plaintext token in `api.token`; both files are created with
owner-only permissions (0600) and existing files are never overwritten. Move the token
to your secret manager and remove the local token file after enrollment.
Because the configuration is owner-only, the service runs as
`CIPHERRUN_UID:CIPHERRUN_GID`, the owner of `api.toml`; without them it runs as
the image's non-root user 65532, which must then own the file
(`sudo chown 65532:65532 api.toml`), or the server exits with `Permission
denied`. Set them to a non-root account. The Compose file gives the
container `stop_grace_period: 30s`, more than the default 25 s
`shutdown_grace_seconds`, so `docker compose stop` lets running scans be
released instead of killing the server after Docker's default 10 s. The image
declares no Docker `HEALTHCHECK`: a command run inside the container cannot
tell whether the API answers, so probe `GET /health` from the orchestrator
(a Kubernetes `httpGet` probe, or a load balancer health check).
The image runs as a non-root user that cannot modify the `cipherrun` binary,
which root owns.

Administrators can rotate or revoke credentials without restarting the API:
`GET /api/v1/credentials`, `POST /api/v1/credentials`,
`POST /api/v1/credentials/{key_id}/rotate`, and
`POST /api/v1/credentials/{key_id}/revoke`. Create and rotate responses contain
the new plaintext secret once; list and revoke responses contain metadata only.
Changes are synchronously persisted to the owner-only API TOML file, and the
last active administrator credential cannot be revoked (409). Revocation is
permanent: rotating a revoked credential returns 409 and leaves it revoked
(create a new credential instead). Rotating or revoking an unknown `key_id`
returns 404.

`ReadOnly` credentials can only read existing scans. Anything that starts a
scan needs at least `User`: `POST /api/v1/scan` and
`GET /api/v1/compliance/{framework}`, which runs a fresh full scan of the
target.

Like the CLI's `--headers`, the scan option `test_http_headers` sends an HTTPS
request to the scanned port, so it is refused with 400 `BAD_REQUEST` together
with a `starttls_protocol` or on an RDP target (port 3389). `full_scan`, and
the full scans of the compliance and policy-evaluation endpoints, check the
headers only on HTTPS targets, as `--full` does, so they still scan mail and
RDP services.

JSON request bodies (scan, credential, policy and policy-evaluation requests)
follow Kubernetes server-side field validation through the `fieldValidation`
query parameter. With the default `Warn`, unknown fields (nested ones as
dotted paths, e.g. `options.ful_scan`) are ignored but reported in one
`Warning: 299 - "unknown field \"options.ful_scan\""` header each and in a
`warnings` array added to JSON object responses, so typos are no longer
silent. `?fieldValidation=Strict` rejects such a request with 400 naming the
fields, `?fieldValidation=Ignore` keeps the old silent behaviour, and any other
value returns 400. At most 32 fields are listed per request. The OpenAPI document
declares the `Warning` header and the optional `warnings` property on these
operations, so generated clients expose them.

A request that runs longer than `request_timeout_seconds` (default 300) is
answered with `503 Service Unavailable`, error code `TIMEOUT`, and
`Retry-After: 30`. `408 Request Timeout` is not used: RFC 9110 §15.5.9
reserves it for a client that is too slow to send its request, while a slow
handler is a temporary server-side condition. The OpenAPI document lists this
503 on every operation. A client that does not finish sending a request's
headers within 30 seconds (hyper's default header read timeout), or leaves a
keep-alive connection idle that long, has its connection closed without a
response, so half-sent requests cannot pile up and exhaust the server's sockets.

### CT Discovery Monitoring

CT streaming can feed the existing monitoring scheduler, scanner, and alert
channels. Configure an explicit suffix allowlist in the monitor TOML:

```toml
[monitor]
ct_discovery_suffixes = ["example.com"]
```

Then run `cipherrun --ct-logs --ct-monitor-config monitor.toml`. CT names are
deduplicated, normalized, and rejected unless they match an allowlisted suffix;
an empty allowlist performs no discovery. An allowlist entry that is an IP
address admits exactly that address from a certificate's iPAddress SANs (such
as Let's Encrypt IP-address certificates, which have no CN), compared as an
address (`2001:DB8:0::1` matches `2001:db8::1`); an address already in the
inventory is not added again. The inventory holds at most 100,000 domains (the
`--monitor-domains` limit too): once full, discovery adds no more names and
logs one `monitor.inventory.ct_discovery_full` warning. `localhost`, `*.local`
and `*.internal` names are skipped (the certificate's other names are still
added) unless `--allow-private` or `--allow-cidr` is given, as for
`--monitor-domain`.

The CT-fed monitor checks the names it discovers exactly as `--monitor` does,
and takes the same network and trust flags: `-4`/`-6`, `--resolvers`,
`--allow-private`, `--allow-cidr`, `--add-ca` and `--phone-out` (for example
`cipherrun --ct-logs --ct-monitor-config monitor.toml --add-ca internal-root.pem
--phone-out`). They apply to the monitor's certificate checks, not to the
downloads from the CT logs, so plain `--ct-logs` without `--ct-monitor-config`
rejects them. An unreadable `--add-ca` or monitor configuration stops the
command before any CT log is contacted.

Each streamed entry lists the dNSName SANs in `subject_an` (terminal `SANs:`)
and the iPAddress SANs in `ip_addresses` (terminal `IP SANs:`), in canonical
text form with IPv6 compressed (RFC 5952). An iPAddress SAN that is not 4 or
16 bytes long makes the entry unparseable, as in a scanned certificate.

Set `job_storage_dir` in `api.toml` for durable standalone job state. Queued,
running, completed, failed, and cancelled jobs survive restarts; interrupted
running jobs are safely returned to the queue, except one interrupted on its
third and last attempt, which is dead-lettered (see below). Omitting it selects the
development-only in-memory backend.
If a job file cannot be written when the executor hands a job back (returned
to the queue, retried, or dead-lettered), the change still takes effect in the
running API and is logged as `scan_jobs.storage.save_failed`; the file keeps
the job running, which the next start returns to the queue. A job whose start
cannot be saved goes back to the queue without running. A scan whose final
status cannot be saved, in any job backend (for example, results larger than
the 4 MiB job-file limit), is retried like a failed scan and dead-lettered as
failed once its attempts are spent, instead of staying running.
Set `job_backend = "database"` when the API is started with a configured
SQLite or PostgreSQL pool to use the transactional SQL job table instead of
file storage. Database jobs use conditional claims and return a running job
whose lease expired to the queue. A queued job whose stored record cannot be decoded is moved
to the `dead_letter` status and logged once as
`scan_jobs.database.unreadable_job` (job ID and error category, never the
record), rather than being claimed and failing again on every dequeue.
An unreadable record in any status is left out of job listings (logged with
the same event, `outcome="skipped"`, once per listing), and fetching it
answers 500 with the standard `INTERNAL_ERROR` body. Retention of database
jobs is judged on each row's own status and completion time columns, so
unreadable records still expire; a dead-lettered unreadable record keeps the
retention period from the moment it was dead-lettered.
`job_queue_capacity` caps queued plus running database jobs atomically: the
check is part of the insert (serialised by SQLite's write lock, and by a
transaction-scoped advisory lock on PostgreSQL), so simultaneous submissions
from any number of API nodes cannot overfill the queue.
For distributed execution, set `local_executor = false` in the API config and
run one or more workers against the same SQL database:

```bash
cipherrun --worker --api-config api.toml --db-config database.toml
```

Workers reuse the scanner, lease heartbeat, retry, dead-letter, webhook, and
CIDR policy code from the API executor; `local_executor = false` is rejected
unless `job_backend = "database"` is selected. A worker writes each finished
scan to the scan history database of its `--db-config`, as the API server's
local executor does, so `GET /api/v1/history/{domain}`, `/certificates` and the
top domains of `/stats` see scans that workers ran.
Running jobs renew their two-minute database lease every 30 seconds while
scanning, so the job of a worker that crashed or lost the database runs again
on another worker within about two minutes (each process looks for expired
leases every 10 seconds). Every claim carries its own fencing token: a worker
that stalled past its lease (a long pause, a database partition) can no longer
renew, update or finish the job once it was recovered or claimed again. It
stops its scan at its next heartbeat or write, stores no results, sends no
webhook and logs `scan_job.lease_lost` (WARN, with the `stage` that found it),
so a job is never scanned twice in parallel and the attempt that holds it
keeps its record. Each lost attempt counts as
one of the job's three: a job whose executor stopped during its third attempt
is dead-lettered (`failed`, `error` saying its executor stopped on each of its
attempts, logged as `scan_job.dead_lettered` with `error_code="executor_lost"`)
instead of run again, so a scan that crashes its worker does not crash every
worker in turn. An executor claims a job only
when it has a free `max_concurrent_scans` slot, so jobs it cannot start yet
stay queued for idle executors and workers. Transient scan failures
(timeouts, refused or reset connections, failed handshakes, DNS server
failures) are retried up to three attempts, after a backoff of 10 seconds
before the second attempt and 20 before the third (doubling per failure up to
six minutes, like a Kubernetes Job, each spread by up to 20% so jobs that
failed together do not retry together). A job waiting out its backoff stays
`queued`, with `retry_at` in `GET /api/v1/scan/{id}` (and in the `retrying`
WebSocket progress message) saying when the next attempt may start and `error` holding the last failure; no executor or worker
claims it earlier, other jobs run meanwhile, and it can be cancelled. Exhausted
jobs remain queryable as failed dead-letter records instead of being silently
discarded. A scan that ran to its end is `completed` even when part of it could
not be covered (a phase that could not complete, an address of a multi-IP scan
or an MX host that could not be scanned, the cases for which the CLI exits 1):
`GET /api/v1/scan/{id}`, the `completed` WebSocket message and the webhook then
carry `"incomplete": true` with `failed_phases` (`phase`, `error`, and
`location` for an address or MX host) and `failed_endpoints` (`endpoint`,
`error`), and `"incomplete": false` for a complete scan. The result JSON lists
the scan's own `failed_phases` too, beside `scan_warnings`. The synchronous
scans of `GET /api/v1/compliance/{framework}` and `POST
/api/v1/policies/{id}/evaluate` carry the same `incomplete`, `failed_phases`
and `failed_endpoints` beside their verdict (`status`, `compliant`), which
judges only what the scan measured, and the compliance `terminal` format
starts with a `Scan incomplete:` block naming each gap. Permanent
failures fail on the first attempt without a retry: a target whose name does
not exist (NXDOMAIN or no address records, from the system resolver or
the configured `--resolvers`) and a request the scan rejects as
invalid, such as a target outside `worker_allowed_cidrs`. A scan cancelled
while its failed attempt is being finalised stays cancelled: it is neither
retried nor recorded as failed. Cancellation also wins over a scan that
completes or fails at the moment it is cancelled: once `DELETE
/api/v1/scan/{id}` has answered that the scan was cancelled, the job stays
cancelled, and results that arrive with the cancellation are discarded (not
saved to scan history, counted, or announced by webhook). A job an executor claimed but had not started
when it shut down goes back to the queue, without spending an attempt, for
the next executor or worker to run.
On SIGTERM or SIGINT the API server's executor and `--worker` stop taking new
jobs and wait up to `shutdown_grace_seconds` (default 25, inside Kubernetes'
default 30 s `terminationGracePeriodSeconds` so requeueing finishes before the
SIGKILL) for running scans. Scans still running then
are cancelled, their connections closed, and their jobs returned to the queue
without spending an attempt (logged as `scan_executor.grace_period_expired`
and `scan_job.released_on_shutdown`), instead of staying running until their
database lease expires; `0` releases them at once. Give the
supervisor's kill timeout (`terminationGracePeriodSeconds`, systemd
`TimeoutStopSec`, `docker stop --time`) a few seconds more than this grace
period so the release reaches the database. The HTTP server stops accepting
connections at the signal and gives open requests the same grace period;
connections still open then (such as a client that sent half a request and
went quiet) are closed, logged as `api_server.drain.timeout`, so they cannot
keep the process alive. A single scan attempt may run for
at most `max_scan_duration_seconds` (default 3600, one hour; must be
greater than 0): a longer scan is cancelled and the attempt fails with a
timeout (`scan_job.deadline_exceeded`, error code `timeout`), which is
retried like any other timeout. Blocking OpenSSL probes already running when a
scan is cancelled finish on their own socket timeouts; their results are
discarded.
`job_retention_seconds` controls terminal job TTL (seven days by default; the
config is rejected when the value is beyond the representable date range);
queued and running work is never removed by retention cleanup. Completed,
failed, cancelled and dead-lettered jobs expire that long after they finished
(database rows written by releases before the completion column use their
queue time).

Browser WebSocket clients obtain a 60-second, one-use URL from
`POST /api/v1/scan/{id}/stream-ticket` using the `X-API-Key` or
`Authorization: Bearer` header. Raw API credentials in query parameters are
rejected. A ticket stops working as soon as its credential is revoked,
rotated or expires.
A request without accepted credentials, including one that sends another
`Authorization` scheme such as `Basic`, gets `401 Unauthorized` with the
challenge `WWW-Authenticate: Bearer realm="cipherrun"` (RFC 9110 §11.6.1).
Per-scan progress streams forward only matching scan IDs and close after
completion, failure, cancellation, or a lag notice; reconnect or poll scan
status after a lag notice. A stream opened for a scan that has already finished
sends that terminal message (`completed`, `failed` with its error, or
`cancelled`) right after `connected` and closes. With `local_executor = false`
the API process does not run the scans, so a stream re-reads the job from the
shared queue every second and forwards its progress and outcome. After a terminal or lag frame, the server waits up to
one second for the peer to finish the WebSocket close handshake, then logs a
structured timeout and closes the connection.

To enable scan-completion webhooks, point `webhook_signing_secret_file` at an
owner-only file containing at least 32 random bytes; without it, a scan
request with `webhook_url` is refused with 503 `SERVICE_UNAVAILABLE`. Deliveries include
`X-CipherRun-Event`, `X-CipherRun-Delivery`, `X-CipherRun-Timestamp`, and an
`X-CipherRun-Signature: v1=<hex HMAC-SHA256>` over `<timestamp>.<body>`; a
transport error, 408, 425, 429 or 5xx is retried, for at most three attempts
(250 ms, then 500 ms apart) with the same delivery ID, timestamp and signature. Webhook URLs must resolve only to
public addresses: private, link-local, NAT64-mapped and loopback targets are
rejected when the scan is submitted and again before each delivery (so a DNS
change after submission cannot redirect it). Deliveries connect straight to
the vetted addresses and ignore `HTTP_PROXY`/`HTTPS_PROXY`, since a proxy would
resolve the name again itself; monitor Slack, Teams and webhook alerts do the
same. For local development only, set
`allow_loopback_webhooks: true` in the API config to accept loopback IP literals
(`http://127.0.0.1:<port>/`, `http://[::1]:<port>/`); hostnames such as
`localhost` stay blocked. Leave it off on shared servers, where any `user` key
could otherwise make the server send signed POSTs to local services.

Administrator credentials can scrape `/api/v1/metrics` in Prometheus text format;
the counters are process-wide, so other credentials get 403. Its scan counters
count only the scans this process accepted or ran (Prometheus sums them over
processes). The scan figures of `/api/v1/stats` (`total_scans`,
`completed_scans`, `failed_scans`, `avg_scan_duration_seconds`,
`scans_last_24h`, `scans_last_7d`) come from the job store instead, so every
API node reports the same numbers, they include scans run by `--worker`
processes and they survive restarts with file or database job storage. They
count the jobs the store still holds: finished jobs leave it after
`job_retention_seconds` (seven days by default), and the in-memory and file
backends keep at most `job_queue_capacity` finished jobs. Failed counts
include dead-lettered jobs; the average covers completed jobs that recorded a
run time. `api_usage` still describes the requests this API process served. The unauthenticated
`/health` and `/api/v1/health` report only status, version, uptime and the
database and queue state, like Kubernetes `/livez` and `/readyz`; active and
queued scan counts are on `/api/v1/metrics`.
Every API response also carries an `X-Request-ID` value for correlating logs
and client reports. Each request is recorded as one `api.request.completed`
event on the structured `audit` tracing target (request ID, method, route
template, status, duration and `client_ip`); query strings and bodies are
intentionally excluded. Route that target to your audit sink with the log
filter (for example `RUST_LOG=info,audit=info`).

Credentials assigned to the same `tenant_id` share the configured request quota;
unscoped credentials remain isolated per key. An empty or whitespace-only
`tenant_id`, `key_id` or `principal_id` is rejected when the API config loads
(and by `POST /api/v1/credentials`); omit `tenant_id` for an unscoped
credential, since an empty tenant would share the stored jobs of unscoped
principals.

Failed authentications are throttled per client address, which the per-key
quota cannot do because it needs a valid key. Each 401 answer counts against
the client address (an IPv4 address or an IPv6 /64, resolved through
`trusted_proxy_cidrs` as for the audit event); an address that collects
`auth_failure_limit` failures (default 10) within
`auth_failure_window_seconds` (default 300, at most 86400) gets 429
(`RateLimitErrorResponse` with `Retry-After`) for every request for one window,
before its credentials are checked, so a valid key from that address waits too
while other clients behind the same proxy are unaffected. Health checks and
Swagger UI are exempt, at most 10,000 addresses are tracked, and
`auth_failure_limit = 0` disables the throttle. Each throttled address raises
one `api.auth.throttled` WARN on the `audit` target with its `client_ip`; the
attempted keys are never logged.

Set `worker_allowed_cidrs` in the API config to constrain worker DNS results to
administrator-owned network scopes. The client cannot widen this list; every
resolved private address must match an allowlisted CIDR. A private IP literal
target or `options.ip` override inside the scope is accepted like a hostname
resolving there, and `localhost`/`.local`/`.internal` names are judged on their
resolved addresses, as the CLI does with `--allow-cidr`. The same scope applies
to `POST /api/v1/scan` and to the scans that `GET /api/v1/compliance/{framework}`
and `POST /api/v1/policies/{id}/evaluate` run in the API process; a target
refused by it is answered with 400. A resolved name the scope refuses is
explained with the server setting, not the CLI flags API clients cannot pass
(`Resolved target uses private/reserved address ::1; it is outside the
server's worker_allowed_cidrs`), and a queued job the worker refuses carries
the same text in its `error`.
API `target` values take the CLI's spellings: `host`, `host:port`, `[IPv6]:port`
or an `http(s)://host[:port]` URL (scheme default port; a path, query or
credentials are refused). An IP-literal `target` or `ip` override of the
family that `ipv4_only`/`ipv6_only` excludes is refused with 400 at submit
(`target 8.8.8.8 is an IPv4 address, but ipv6_only is set; ...`) by the scan
and policy evaluation routes, instead of being queued to fail later.
With `local_executor = false` each process applies its own
`worker_allowed_cidrs`, and a queued scan must pass both: `POST /api/v1/scan`
resolves a hostname on the API node (honouring `ipv4_only`/`ipv6_only`) and
refuses it with 400 when an address it would connect to is private and outside
the API node's scope, exactly as it refuses an IP literal there, and the worker
checks every target again against its own scope when it connects (a refusal
there fails the job without a retry). A name the API node cannot resolve
(split-horizon DNS, a resolver outage) or that has no address of the requested
family is queued and left to the worker. Give the API nodes a scope that is
no wider than the workers' so that a request is not accepted and then fail.
Set `trusted_proxy_cidrs` before deploying behind a reverse proxy. `X-Forwarded-For`
is ignored unless the immediate TCP peer belongs to one of these CIDRs; behind
trusted proxies the audit event's `client_ip` is the rightmost forwarded address
that is not itself a trusted proxy (nginx `real_ip_recursive on`), since entries
to its left were written by the client and can be forged.
Historical scans, certificate inventory, and `/api/v1/stats` are scoped to the
authenticated principal and tenant for non-admin credentials; a certificate
that several tenants scanned lists, and matches the hostname filter on, only the
caller's own hostnames. Administrator credentials retain global visibility; process-wide counters are never exposed to
non-admin callers.

Policies (`policy_dir`) are tenant-scoped like Kubernetes namespaced
resources: each tenant has its own namespace of policy IDs, so tenants A and B
can both create a policy named `pci`. Tenant `T` stores its policies in
`<policy_dir>/tenants/<hex SHA-256 of T>/<id>.yaml`; credentials without a
tenant use `<policy_dir>/<id>.yaml`. `POST /api/v1/policies`,
`GET /api/v1/policies/{id}` and `POST /api/v1/policies/{id}/evaluate` address
the caller's own tenant; administrators pick another one with `?tenant=<id>`
(`?tenant=` for the tenant-less namespace), while other credentials naming a
foreign tenant get 403. Inside a namespace a policy stays private to the
principal that created it (others get 404, the same answer as for a missing
policy). The owner is stored in the file as JSON strings
(`# Principal: "alice"`, `# Tenant: "none"`), so every principal and tenant ID
round-trips exactly; older unquoted values are still read, with `none` meaning
no tenant. At startup, policies
written before namespacing whose `# Tenant:` owner is a tenant move into that
tenant's namespace and keep working for their owner. Files owned by a
tenant-less principal stay in place, and files without a `# Principal:` owner
(written before ownership was recorded) stay in the tenant-less namespace,
reachable by administrators only, as before. A file that cannot be read or
moved, or whose name is already taken in the target namespace, is left in
place with an `api.policy.migration.skipped` warning.

A policy stored through the API `extends` another policy by its policy ID
(`extends: base`; `base.yaml` is accepted as the same ID), only within the
same namespace and only one the caller may read, like a Kubernetes reference
to a ConfigMap of the Pod's own namespace. Paths, `..`, other tenants'
policies and other principals' policies are rejected with 400. The reference
is resolved, with the same deep merge, cycle and depth checks as `--policy`
files, when the policy is created or updated (so a child section may omit
`action` and inherit it) and again at every evaluation, so a child sees its
parent's current rules. A parent that was removed, or a stored policy that no
longer loads, makes `POST /api/v1/policies/{id}/evaluate` answer 409 with
the reason. API errors name policies by ID (`policy 'base'`), never by their
path on the server.

`POST /api/v1/policies/{id}/evaluate` scans the phases the policy judges in
addition to the request's `options`: a `protocols`, `ciphers`, `certificates`
or `vulnerabilities` section turns on protocol testing, cipher enumeration,
certificate analysis or the vulnerability checks, and a `rating` or
`compliance` section a full scan, so `{"test_protocols": true}` with a cipher
policy still enumerates the suites. Options that request no scan work at all
are still refused with 400. When a section's input was never collected (a CLI
`--policy` scan with `--no-ciphersuites`), its rules are not judged on the
missing data: the section reports one `<section>.not_evaluated` violation
("Cipher rules were not evaluated: the scan did not enumerate cipher suites")
with the section's `action`, like an inconclusive check, instead of passing or
blaming a cipher enumeration that did not run.

Build with `--features otel` to export tracing spans through the standard OTLP
HTTP exporter. Export is opt-in even in that build: it starts only when
`OTEL_EXPORTER_OTLP_ENDPOINT` or `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` is set or
`OTEL_TRACES_EXPORTER` lists `otlp` (`OTEL_TRACES_EXPORTER=none` or
`OTEL_SDK_DISABLED=true` turn it off). Otherwise spans keep their trace context
for log and job correlation but no collector is contacted, and the startup log
records `telemetry.exporter.disabled` at DEBUG (`telemetry.exporter.enabled` at
INFO when exporting). The exporter follows the other `OTEL_EXPORTER_OTLP_*`
environment variables; without the feature, no telemetry backend is contacted. The application only
installs the global OpenTelemetry provider after its tracing subscriber starts
successfully; constructing the telemetry layer alone has no global side effect.

### Logging and diagnosis

CipherRun uses Rust `tracing`. Logs go to stderr; pass `--logfile FILE` to also
write them to daily-rotated files in a dedicated `.<FILE>.d` directory beside
the requested path. Up to seven daily files are retained. The default level is
`info` for CipherRun's own events and `warn` for dependencies (opentelemetry,
hyper, h2, rustls, reqwest, ...), so their INFO chatter such as "Global tracer
provider is set" stays off stderr while their warnings and errors still show;
`-v` enables `debug` for CipherRun and `info` for dependencies, and `-vv`
enables `trace` everywhere. Below `-vv`, `hickory_net` logs errors only: its
DNSSEC validator warns with the whole DNS response (several KB of untrusted
records) for each unsigned zone, which the DNSSEC verdict already reports;
`RUST_LOG=hickory_net=warn` shows those warnings. `RUST_LOG` takes
precedence and supports standard module directives, for example
`RUST_LOG=warn,cipherrun::api=debug`. An invalid
directive is ignored with a `logging.filter.directive_ignored` warning on
stderr and the valid ones still apply; when none is valid (or `RUST_LOG` is
empty) the selected verbosity applies. The same filter limits events sent
to OTLP. The standalone worker uses the same `RUST_LOG` filter and defaults.
Concurrent initialization calls are serialized; later callers reuse the
already installed global subscriber.
SQLx query statement events are suppressed from CipherRun's built-in text, JSON,
and OTLP destinations because SQL text can contain sensitive literals. Pools
created by CipherRun also disable SQLx statement logging at the connection
level. Keep variable data bound instead of embedding it in SQL text. If an
application installs its own subscriber or supplies its own SQLx pool, that
owner controls statement logging and must keep it disabled or redact it.
Database lifecycle events remain available: successful pool creation emits
`database.pool.connected` with the backend, connection duration, and outcome;
the event omits database paths and connection strings. Successful migration
setup emits `database.migrations.completed` with backend, duration, and
readiness outcome. SQLite and PostgreSQL migrations are compiled into the
binary, so `--db-init`, `--store`, `--serve`, and `--worker` work from any
working directory; a `migrations/` folder in the current directory is never
read. Processes that start together against one database (`--serve` and its
`--worker`s) apply the migrations and create the job-queue table one at a
time, PostgreSQL under an advisory lock and SQLite under a `BEGIN IMMEDIATE`
write transaction, so none of them fails on another's schema change.
The PostgreSQL `password` key is optional: without it the password comes from
`PGPASSWORD`, else from the password file named by `PGPASSFILE` (default
`~/.pgpass`), as libpq reads them, so the config file need not hold the secret.
A `password` in the file still works but logs the WARN
`database.config.password_in_connection_string` at each connection. The database config's `[retention] max_age_days` deletes scans older
than that many days whenever CipherRun opens the database (`--store`,
`--history`, `--cleanup-days`, `--db-init`), at `--serve` startup and hourly
while the API server runs; `0` or no `[retention]` section keeps scans
forever. Each sweep emits `database.retention.applied` with `max_age_days`,
`deleted_count` and duration, and a failed background sweep emits
`database.retention.failed` with an error code. `--store` records a protocol
test that ended inconclusive and a cipher list that failed probes may have left
incomplete; `--compare` and `--changes` leave such a protocol (and its cipher
list) out instead of reporting it, its suites or the preferred protocol as
changed, and `--trends` counts no TLS 1.3/1.2 adoption point for a scan whose
test of that version was inconclusive, nor a vulnerability-count point for a
scan that ran no vulnerability check (the default baseline, `-p`), which would
read as zero findings. `--trends --json` reports each section on its own
(`rating_trend`, `vulnerability_trend`, `protocol_trend`,
`cipher_strength_trend`) and names a section the window has no data for in
`no_data` with the reason (`rating_trend` is `null` when no scan was rated), so
a window of unrated `-p` scans still reports its protocol trend; only a window
without any scan is an error. `--dashboard`'s `latest_grade` and
`latest_score` come from the newest rated scan of the period, named by
`latest_rated_scan_id` and `latest_rated_at`, so an unrated scan stored after
it does not blank them. A scan graded `Unverified` (rating not assessed) counts
as unrated there too: it is left out of the rating trend's points, mean and
direction, the dashboard's rating chart, `avg_score` and latest grade. It also records which vulnerability checks a scan settled (confirmed
or not vulnerable): a finding is reported as resolved or new only when both
scans settled that check, so a scan without vulnerability checks (the default
baseline) or with an inconclusive check no longer reads as "Vulnerability
resolved". Scans stored before this was recorded compare as before. A scan that
was not rated (`-p`, `--disable-rating`), one whose rating was not assessed
(grade `Unverified`: no certificate retrieved, or no cipher suite enumerated,
for example a target that stopped answering) or one that stored no certificate
(protocol-only scan, failed retrieval) leaves the rating or certificate out of
`--compare` and `--changes` instead of reporting it removed, added or changed. They also compare the stored leaf
revocation status: Good to Revoked is a Critical `--changes` event
("Certificate revoked") and `revocation_changed` in `--compare`
(`scan_1_revocation`/`scan_2_revocation`), and Revoked to Good is Info; a scan
whose status was not settled (not checked, `Unknown`, `Error`) is not compared.
A replaced leaf of another key type ("Certificate key size changed") is ranked
by security strength, not bit count (NIST SP 800-57 Part 1 Table 2: ECDSA P-384
is as strong as RSA 7680), so RSA 2048 to ECDSA P-384 is Low and ECDSA P-256 to
RSA 2048 is High.
A multi-IP scan stores the certificate chain of every address (and a `--mx`
scan that of every MX host and its addresses) besides the representative chain,
each linked to the endpoint that served it (`scan_certificates.endpoint`; NULL
for the representative chain and for scans stored before). The certificate
inventory (`GET /api/v1/certificates`, including `expiring_within_days`
queries) therefore lists a weak or expired certificate
left on one backend, once per certificate, with the endpoints that served it in
`endpoints`. `--compare` lists an endpoint whose leaf changed on its own in
`certificate_diff.endpoint_changes` ("ENDPOINT CERTIFICATE CHANGES"), and
`--changes` reports it with the endpoint in the description ("Certificate
renewed or replaced on ::1"); a renewal on every address is reported once, and
an endpoint the earlier scan did not reach is reported only when it serves a
leaf that scan did not record. Another key type's chain that was added or
removed (a dual RSA+ECDSA server dropping its RSA certificate) is a change as
well: `scan_2_cert` is null and the line reads `RSA: ... → (no longer
served)`, and `--changes` says "RSA certificate chain no longer served" or
"RSA certificate chain now served".
A stored multi-IP scan also keeps the protocols, cipher suites and overall
grade of every address it reached (rows with `endpoint` set in `protocols`,
`cipher_suites` and `ratings`, category `overall`; NULL is the worst-case
aggregate and every row stored before), so `--compare` (`endpoint_changes`,
"ENDPOINT CHANGES") and `--changes` ("Protocol removed on 192.0.2.1: TLS 1.3",
"Overall rating changed on 192.0.2.1") report a backend change the aggregate
masks, with the rule of `cipherrun diff`: only addresses both scans reached are
compared, a change every address made the way the aggregate did is reported
once in the aggregate, a new address is left to the aggregate, and an
address's inconclusive protocols and incomplete cipher lists are skipped. An
address whose suites were enumerated but none accepted (`protocols.ciphers_enumerated`)
is compared as having no suites, so the suites it dropped are listed; one whose
suites were not enumerated is not compared, nor is one stored before that column
without cipher rows. A scan stored before these rows compares no address. `--trends`, `--dashboard`
and the aggregate sections of `--compare`/`--changes` read the aggregate rows
only. A stored `--mx` scan keeps the same rows for every MX host it scanned
(`mx1.example.com`) and, for a multi-IP MX host, every address it reached
(`mx1.example.com (192.0.2.1)`), labelled as its stored certificates are, so a
change on one MX host that the domain aggregate masks is reported ("Protocol
removed on mx1.example.com: TLS 1.3") with the same rule.
`--history`,
`--compare`, `--changes`, `--trends` and `--dashboard` only read stored scans,
so they accept `localhost`, `*.local` and `*.internal` targets stored with
`--allow-private`, as the API history endpoints do, and match the hostname
case-insensitively (RFC 4343), so `Example.COM` finds scans of `example.com`. Scan persistence, repository reads/writes, scan history,
certificate inventory, analytics, and database job-queue operations create
opt-in DEBUG spans with static operation names; they inherit request
correlation and omit SQL, identifiers, and input records. With the `otel`
feature enabled, set a matching `RUST_LOG` directive (for example
`cipherrun=debug`) to export their duration and parent trace context.
DNS cache hit/miss events are `TRACE`-level and omit the hostname, avoiding
per-target debug noise during bulk scans.
HTTP/3 ALPN probes explicitly send HTTP/3 requests over QUIC and emit one `http3.request.inconclusive` event whose
`error_category` is `timeout`, `connect` or `request`; they omit the target and raw
HTTP client errors. A failed HTTP/3 request (most servers have no QUIC listener)
leaves only HTTP/3 unknown (`http3_inconclusive: true` in JSON and XML, with
`http3_supported` false; "Inconclusive" in the CSV and HTML HTTP/3 row, and
the merged multi-IP result when any address could not tell): ALPN support is decided by the TLS ALPN probes, so
a server that negotiates no protocol there is "ALPN not enabled", not inconclusive. The rustls ALPN probe offers the ML-KEM groups after the classical ones, so a server that accepts only X25519MLKEM768 is probed too. A TLS ALPN probe that rustls cannot complete (a server limited to TLS 1.0/1.1, CBC or DHE suites) is repeated through OpenSSL at security level 0, which reads the selected protocol from the same handshake. Host-bearing `hyper_util::client::legacy` diagnostics stay
disabled even when `RUST_LOG` enables TRACE; CipherRun emits its own sanitized
request outcome instead.
CRL revocation checks emit `certificate.revocation.crl.completed` with `good` or
`revoked` outcome and duration; CRL failures include a stable error code and
duration without logging the distribution-point URL.
Revocation downloads pin the distribution-point host to every validated
address (IPv4 first) so CRL/OCSP checks also work on hosts without IPv6
routing. They, and AIA caIssuers downloads, connect straight to those
addresses and ignore `HTTP_PROXY`/`HTTPS_PROXY`, since a proxy would resolve
the name again itself (a DNS answer that changed to a private address after
the check would reach it). OCSP responses are trusted only when signed by the certificate's
issuer (usually an intermediate CA, which serves as the trust anchor) or by a
responder it delegated with `id-kp-OCSPSigning`; any other signer, a stale
response or a bad signature makes the check an error, never `good`.
OCSP is tried first; when it gives no definite answer (an error or `unknown`)
the CRL is checked instead and its answer is reported with method `CRL` and a
note of the OCSP outcome. If the CRL cannot answer either, the OCSP outcome
stands; it is never reported as not revoked.
A leaf carrying OCSP Must-Staple (TLS Feature `status_request`, RFC 7633) is
always probed for a stapled response, even without `--ocsp`; when the TLS 1.2
probe (or, on TLS 1.3-only servers, the OpenSSL SCT handshake) completes
without one, the certificate gets a `High` `MustStapleNotStapled` issue and is
not valid, since Firefox refuses such a connection. If both probes fail no
verdict is given. The grade is unchanged.
A stapled OCSP response is verified like a fetched one (signed by the issuer
or a responder it delegated, for the leaf's CertID, inside its
thisUpdate/nextUpdate window): `stapled_response_valid` is `true` only then,
`false` for a staple that fails (for another certificate, forged, stale or
unreadable; a must-staple leaf then gets `MustStapleNotStapled` too), and
`null` when the server sent no issuer to verify it against. A verified staple
is revocation evidence without `--phone-out`: its status is reported with
method `OCSPStapling`, and a stapled `revoked` grades `F` like a looked-up one;
it never replaces a definite lookup answer except to report a revocation.
OCSP and CRL lookups contact the CA about the scanned certificate, so, as
in testssl.sh, they only run with `--phone-out`, which, like `--add-ca`, is
rejected by a scan that runs no certificate analysis (e.g. `-p` alone). Without it (and without a
verified staple) the revocation status is `NotChecked` with the note
"Revocation not checked: OCSP/CRL lookups need --phone-out" (JSON
`certificate_chain.revocation.details`, a terminal `Note:` line), and the
rating carries the warning "Revocation not checked (OCSP/CRL lookups need
--phone-out) - a revoked certificate would grade F": SSL Labs always looks
revocation up, so a grade without the lookup does not say the certificate is
not revoked. The warning is about the scan, not the server, so it does not
withhold the A+ an HSTS header earns (letsencrypt.org is A+ as on SSL Labs).
A leaf that names neither an OCSP responder nor a CRL distribution point
(typical of private CAs) has nothing to look up, so with or without
`--phone-out` its status is `Unknown` ("No revocation checking method
available") and the rating adds no warning.
A certificate confirmed revoked under `--phone-out` grades `F`, as
SSL Labs does, with a certificate score of 0 (as for an untrusted one); `T`, `M`, and `Unverified` grades are kept. Revocation is not a
trust issue `--no-check-certificate` ignores: SSL Labs' `gradeTrustIgnored` for
a revoked certificate is `F` as well. `--hardfail` makes
an unknown or failed revocation check fail the grade the same way
(`certificate.revocation.hard_fail`) while the certificate analysis and its
revocation outcome stay in the report.
When rustls cannot complete a handshake (TLS 1.0/1.1-only servers or servers
limited to legacy suites), the certificate phase retries with a permissive
OpenSSL handshake and then reads the clear-text TLS 1.2 Certificate message
from a raw ClientHello, so such servers are graded instead of `Unverified`;
`certificate.fetch.legacy_fallback` records the method, duration, and outcome.
Likewise, when cipher enumeration runs and a TLS protocol is supported but no
cipher suite could be enumerated (for example every probe timed out under
rate limiting), the grade is `Unverified` with score 0 and a warning, instead
of crediting a perfect cipher score to missing data. Definitive `F`, `T` and
`M` grades are kept. The default (baseline) scan enumerates every cipher suite,
including RC4, 3DES, DES, EXPORT, NULL and MD5 suites, so the grade of a server
limited to legacy suites reflects them instead of seeing no cipher at all.
The grade applies the SSL Labs caps for those suites: no TLS 1.2 (nor 1.3; an
inconclusive probe, e.g. a timeout, does not count as missing) or
RC4 with TLS 1.1+ caps it at `C`, RC4 on older protocols at `B`, and an
RC4-only server is graded `F`, and so is any suite weaker than 112 bits that
is not NULL or EXPORT, such as single DES ("Cipher suites weaker than 112 bits
supported - grade F", rating guide 2009n, graded F as testssl.sh does). A
64-bit block cipher (3DES) caps it at `C`
only when TLS 1.1+ would negotiate it (the server prefers it or offers nothing
else), matching SSL Labs, which leaves google.com's last-resort 3DES at `B`;
SSL 3.0 as the best protocol grades `F`, and so does any anonymous
(unauthenticated) suite (`TLS_DH_anon_*`, `TLS_ECDH_anon_*`), whose key
exchange scores 0 as in the SSL Labs Rating Guide, as does a leaf key found in
the Debian OpenSSL weak-key blacklist (CVE-2008-0166, table 4 "Weak key":
every RSA-512/1024/2048/4096 key of Debian's openssl-blacklist and
openssl-blacklist-extra 0.5-3, matched as `openssl-vulnkey` does on the SHA-1
of the `Modulus=` line, embedded in `data/debian_blacklist.bin` (48 of the 80
bits Debian keeps, so a random key matches by chance about once in 2.4 x 10^8;
other key types are not listed and stay unchecked); its source and digests are
in `data/debian_blacklist.meta.json`) (these F grades, like SSL 2.0
and NULL/EXPORT suites, still yield to `T` for an untrusted certificate and `M`
for a name mismatch, as SSL Labs grades them, F being its trust-ignored grade,
and then read "grade F if certificate issues are ignored"; every F reason and
every other cap that applies is listed, as SSL Labs lists them all, and under
`T`, `M` or a certificate-less `Unverified` every F reason and cap (DH
parameters, weak suites, vulnerabilities, protocol caps included) ends with
"if certificate issues are ignored");
no forward-secrecy suite, or no AEAD
suite, caps the grade at `B` (applied only when no cipher probe failed, since
an incomplete list does not prove the suites are missing);
each cap is listed in the rating warnings.
Protocol caps are listed the same way: no TLS 1.3 caps the grade at `A-`
(the score itself maps as in the SSL Labs Rating Guide, 80 or more being `A`,
65 `B`, 50 `C`, 35 `D`, 20 `E`, below 20 `F`, so `A-` only ever comes from a
cap; the score is 30% protocol support, the average of the best and worst
protocol scored SSL 2.0 0, SSL 3.0 80, TLS 1.0 90, TLS 1.1 95, TLS 1.2/1.3 100,
30% key exchange, the guide's key-strength row of the weakest of the leaf
certificate key, the DH parameters and the accepted key exchange groups as
RSA-equivalent bits (anonymous 0, export 40, under 512 bits 20, under 1024 40,
under 2048 80, under 4096 90, otherwise 100: RSA 2048 and P-256/X25519 score
90), and 40% cipher strength, the average of the strongest and weakest suite
scored 0 bits 0, under 128 bits 20, under 256 bits 80 (3DES counts as 168
bits, the guide's example), 256 bits 100), a protocol whose ServerHello lacks the
RFC 5746 `renegotiation_info` extension ("Secure renegotiation (RFC 5746) not
supported", an SSL Labs warning since 2009e) at `A-` as well,
TLS 1.0 or TLS 1.1 at `B` and SSL 3.0 at `C` (POODLE), or at `B` when the
complete SSL 3.0 suite list has no CBC suite (only RC4/NULL), as the rating
guide caps SSL 3.0 at B (2009h) and POODLE at C (2009g). A TLS 1.3 probe that was
inconclusive (timeout, rate limiting) does not cap the grade; it adds the
warning "TLS 1.3 support inconclusive - grade based on incomplete data", which
withholds A+. On a multi-IP host the protocol table, the exports, the stored
scan and the grade show SSL 2.0, SSL 3.0, TLS 1.0 and TLS 1.1 as supported
when any address accepts them, since a client can land on that address, and
TLS 1.2/1.3 only when every address accepts them. The certificate shown is the chain most addresses serve,
but the grade is computed with every distinct chain served and the worst one
wins, so an expired certificate left on one address grades `T`. Each address
is also graded on its own, as SSL Labs grades every endpoint, and the host gets
the worst grade, so one address without forward secrecy, preferring 3DES or
offering only RC4 is not hidden by the suites of the others.
Renegotiation is tested on a real TLS 1.2 session: a server that sends no
`renegotiation_info` (RFC 5746), including one whose ServerHello has no
extensions at all (typical of pre-RFC 5746 servers), is reported as "secure
renegotiation not supported", and CipherRun then requests a renegotiation with legacy
renegotiation allowed; only a server that completes it is Vulnerable to insecure
renegotiation (CVE-2009-3555). Servers that refuse or ignore the request are not
vulnerable, and a failed session is Inconclusive. The same attempt runs three times and
feeds a separate finding, client-initiated renegotiation (CVE-2011-1473,
`CR-TLS-CLIENT-RENEGOTIATION-001`), reported like testssl.sh and SSL Labs: a
server that accepts all three is Vulnerable (Medium, DoS threat), one that refuses
after the first ones is not vulnerable (mitigated, rate-limited), refused or
ignored is not vulnerable, and a server where no TLS 1.0-1.2 session could be set
up is Inconclusive (an SSL 3.0-only server too: the bundled OpenSSL has no SSL 3.0). A server that refuses TLS 1.2 and lower with a
protocol_version alert (TLS 1.3-only) is not vulnerable to either, since TLS 1.3
has no renegotiation (testssl.sh: "TLS 1.3 only server"). Like SSL Labs, it
never changes the grade.
Confirmed vulnerabilities follow the SSL Labs rating guide: Heartbleed, CCS
injection (CVE-2014-0224), Ticketbleed, ROBOT, DROWN, POODLE TLS,
CVE-2016-2107, Zombie POODLE, GOLDENDOODLE, Sleeping POODLE, the 0-length
padding oracle and insecure renegotiation grade `F`; CRIME caps the grade at
`C`, and Logjam grades `F` when the server accepts export DHE or sends a group
below 1024 bits (including one the TLS library refuses as too small) and caps
at `B` for a 1024-bit common prime. Logjam (CVE-2015-4000) follows testssl.sh
`run_logjam` and SSL Labs' `logjam` field: it is the downgrade to export DHE
and the precomputation against groups below 1024 bits or a shared common
prime of 1024 bits or less (weakdh.org, "Imperfect Forward Secrecy"), so a
1024- to 2047-bit group of the server's own is "Not vulnerable" to Logjam and
is reported, and graded, as weak DH parameters instead. The DH group is graded on every scan, not only with `-J`/`-U`:
when the cipher scan accepts a finite-field DHE suite, CipherRun reads the
prime the server sends to a DHE-only offer once per scanned address (a
multi-IP scan measures each address in its own scan and keeps the weakest
group, as MX aggregation keeps the weakest host) and
reports it as `dh_group` in JSON (`{"status": "measured", "bits": 1024}`;
a run without the cipher scan, such as `-J` or `-U` alone, takes the group
below 2048 bits that the Logjam probe read, so the weak DH finding is not
lost);
below 1024 bits grades `F`, below 2048 bits caps at `B`, and a group that
could not be measured only adds a warning that withholds A+. The measured
group caps the grade even when Logjam reports the server not vulnerable (its
probe sees only the first address, and a 1024-bit group of its own is not
Logjam); a confirmed Logjam finding that already capped as strictly is not
counted twice, and a confirmed Logjam finding stands in for a group the DH
probe could not measure. POODLE (SSL 3.0), RC4,
SWEET32, NULL and FREAK are graded once, by their protocol or cipher rule.
Vulnerabilities SSL Labs does not test (BREACH, Lucky13, Winshock, ...) deduct
points by severity. Inconclusive findings never change the grade.
A server whose ServerHello selects a cipher suite the probe did not offer
(RFC 5246 §7.4.1.3: the client must abort) has not accepted the offered
suites, so the weak-cipher checks (RC4, NULL, SWEET32, FREAK, Logjam export,
Lucky13 and POODLE CBC screening, Winshock) and ROBOT count that probe as
inconclusive, and DROWN's export check is inconclusive when the SSLv2
SERVER-HELLO lists only ciphers that were not offered. Those weak-cipher
checks also count a probe as inconclusive when the ServerHello negotiates a
different protocol version than the one probed (a TLS 1.2 answer to an SSL
3.0 or TLS 1.0 offer, or a TLS 1.0 answer to a TLS 1.2 offer): the suite was
not accepted in the probed protocol. The RC4, NULL, SWEET32, Lucky13 and FREAK probes
therefore offer their suites over SSL 3.0 as well, so an SSL 3.0-only server
(which answers every TLS hello with an SSL 3.0 ServerHello) is not reported
free of the RC4, 64-bit block, CBC or export-RSA suites it negotiates.
The certificate key follows the same guide: an RSA/DSA key below 2048 bits (or
an EC key below 224 bits) caps the grade at `B`, an RSA/DSA key below 1024 bits
grades `F`, whether it is the leaf's key or an intermediate's on the path, a
leaf RSA key with public exponent 1 grades `F` (a Critical
`InsecureRsaExponent` certificate issue; SSL Labs grades no other exponent),
and a SHA-1 or MD5 signature on the leaf or an intermediate grades
`T`, as SSL Labs no longer trusts it; an MD2/MD4/MD5 signature is also
insecure (rating guide 2009e, `F`), so it grades `F` with trust ignored and
its warning "Insecure certificate signature (MD2/MD4/MD5) - grade F" is
listed under the `T`.
Certificate checks follow the issuance path clients build from the presented
certificates: intermediates sent out of order, duplicates or unrelated extra
certificates do not break trust and are reported as a `Low` `ChainOrder`
issue (SSL Labs "Incorrect order" / "Contains extra certs"). When several sent
certificates carry the issuer's name (a CA's old and re-keyed certificate),
the one whose key signed the certificate below is used, as clients do; when
several of them signed it (an intermediate sent both cross-signed and issued
by its own root, or an expired copy beside the renewed one), every such path
is tried, as Chrome's path builder does, and the first valid one is judged
(without one, the path with the least severe issues), using the platform
trust stores and `--add-ca` roots; compliance, `--policy` and client
simulations judge that same path. A last
certificate that is a cross-signed copy of a stored root (for example ISRG
Root X1 issued by the expired DST Root CA X3) is not checked for expiry or
SHA-1, since clients anchor at the stored root instead.
Name constraints (RFC 5280 §4.2.1.10) of every CA certificate above the leaf
on that path (as sent; a stored root that was not sent is not read) are applied to the leaf's DNS and IP subjectAltNames (never
the CN, which is no identity: a leaf without subjectAltName is a
`HostnameMismatch`): a name in an excluded subtree, or outside the permitted
subtrees of its type, makes the chain untrusted with a Critical `UntrustedCA`
issue (grade `T`), as browsers reject it. Each SAN keeps its certificate
type: a dNSName that spells an address ("10.0.0.1") is checked against dNSName
constraints only, an iPAddress SAN against iPAddress constraints only. Other
name types are not checked.
An intermediate whose extendedKeyUsage lacks serverAuth (and
anyExtendedKeyUsage) cannot issue TLS server certificates in Chrome, Firefox,
Apple or Windows (EKU chaining), so it also makes the chain untrusted with a
Critical `UntrustedCA` issue; a self-issued root's EKU is not checked.
A leaf whose extendedKeyUsage lacks serverAuth (a clientAuth-only
certificate) is a High `MissingExtension` issue and grades `T` (score 0):
RFC 5280 §4.2.1.12 restricts it to the listed purposes and no client accepts
it from a TLS server; `--no-check-certificate` ignores it like other trust
issues.
A leaf or intermediate carrying a critical extension clients do not process
(anything but basicConstraints, keyUsage, extendedKeyUsage, subjectAltName,
nameConstraints, the policy extensions, and Microsoft application policies
beside an EKU; RFC 5280 §4.2, as Chrome/BoringSSL handle them) and a path that
exceeds a CA's basicConstraints pathLenConstraint (RFC 5280 §4.2.1.9) are
rejected by browsers and OpenSSL, so each also makes the chain untrusted with a
Critical `UntrustedCA` issue.
The scanned name is matched as browsers match it: against the dNSName
subjectAltNames (an IP target against the iPAddress ones), never the subject
Common Name (Chrome 58, Firefox 101, Apple, RFC 9525), so a certificate without
subjectAltName is a Critical `HostnameMismatch`. A wildcard is the whole
left-most label, stands for exactly one label, and never covers an ICANN public
suffix or a bare TLD (`*.co.uk`, `*.com`; private registries such as
`*.github.io` are allowed), as in Chrome. DANE-TA name checks for `--mx` keep
RFC 7672's rule: the CN only when the certificate has no subjectAltName.
A chain that does not reach a trusted root is completed, as browsers and
SSL Labs do, by downloading the missing issuers from the Authority Information
Access caIssuers URLs (plain HTTP only, through the same private-address guard
and address pinning as CRL/OCSP, 5 s and 256 KiB per download, at most three
downloads; DER, PKCS#7 or PEM). Such a chain is trusted but gets a `Medium`
`ChainIncomplete` issue naming what the server left out, and the grade is
capped at `B` ("Incomplete certificate chain"), as SSL Labs does; clients that
do not fetch AIA (OpenSSL, curl, Java, many apps) reject it. The downloads
happen without `--phone-out`, only when the presented chain does not reach a
trusted root: a chain that reaches one but breaks a CA constraint (name
constraints, EKU, critical extension, path length) misses no issuer, so
nothing is downloaded (DEBUG `certificate.aia.skipped`).
A server can hold certificates of several key types (an RSA and an ECDSA
certificate, `openssl s_server -dcert`, two nginx `ssl_certificate` lines) and
pick one per client. After the main chain, the certificate phase runs one
OpenSSL handshake per other key type (RSA, ECDSA, EdDSA) offering only that key
type's signature schemes and TLS 1.2 suites, repeated over TLS 1.2 alone when
the server refuses it in TLS 1.3 (Imperva serves its RSA certificate only to
TLS 1.2 clients); a chain whose leaf has that key
type and differs from the main one is validated, completed through AIA and
checked for revocation (its own stapled response) like the main chain, and
reported in JSON `additional_certificate_chains` (each with `key_type` and the
`certificate_chain` fields), in the terminal ("Certificate Analysis (RSA
certificate, also served)"), in an "Additional Certificates" HTML/CSV table
and in XML, as SSL Labs lists every chain (`certChains`). The grade is the
best over the chains, as SSL Labs grades (an expired or incomplete chain beside
a valid one does not lower it), with a note naming each chain that grades worse
("The RSA certificate the server also serves grades T; SSL Labs grades the best
chain"); certificate findings (SARIF, JUnit, `--fail-on`), compliance and `--policy`
certificate rules judge each, prefixed `RSA certificate: `, and the database
stores each with its key type as the endpoint (`RSA`). A multi-IP scan keeps
every backend's chains once each, and the database stores them per address
(`<address> RSA`), since backends can serve different chains of one key type;
an `--mx` scan stores them per host (`<host> RSA`, or `<host> (<address>) RSA`
for an address of a multi-IP host), and its findings name them `MX <host> RSA
certificate: ` (`MX <host> (<address>) RSA certificate: `). The stored endpoint
labels of certificate chains (`scan_certificates.endpoint`) are therefore NULL
for the representative chain, then `<key type>`, `<address>`, `<address> <key
type>`, `<host>`, `<host> <key type>`, `<host> (<address>)` and `<host>
(<address>) <key type>`; `cipherrun diff`, `--compare` and `--changes` name
endpoints the same way. Labels stored as `<host> RSA certificate` by earlier
versions are renamed by a database migration. A server that requires a client certificate in TLS
1.2 refuses these handshakes, so only its main chain is reported.
A key-type handshake that fails (reset, silence, no connection) is a scan
warning ("RSA certificate probe failed (...): a certificate chain the server
serves to RSA clients may be missing"), and so is a chain it gets that the
certificate parser rejects, such as one with a duplicated extension ("RSA
certificate chain does not parse (...)"); either key type is listed in JSON
`unprobed_certificate_key_types` and XML `<unprobed_certificate_key_types>`
(per address on a multi-IP scan) and stored
in `scan_unprobed_certificate_chains` under the same endpoint label: `cipherrun
diff`, `--compare` and `--changes` do not report that chain as added or no
longer served, since the scan did not see whether the server serves it.
A publicly trusted leaf whose validity (notAfter minus notBefore) exceeds the
CA/Browser Forum limit in force on its notBefore date is reported as a `High`
`ValidityTooLong` issue and the certificate as not valid, as Chrome rejects it:
398 days for certificates issued from 2020-09-01, 200 days from 2026-03-15, 100
days from 2027-03-15 and 47 days from 2029-03-15 (Ballot SC-081); older
certificates are held to the limit of their issuance date (825 days from
2018-03-01, 39 months from 2015-04-01, 60 months from 2012-07-01, ten years
before), so a pre-2020 two-year certificate is not flagged. The grade is
unchanged, and roots added with `--add-ca` are exempt, as in those clients.
Cipher strength uses effective security, not the nominal key size: 3DES
(nominal 168-bit key, 112 bits effective) and the other 64-bit block ciphers
(IDEA, RC2) are `LOW`, like RC4, never `MEDIUM`, as sslscan and testssl.sh
report them; a policy `min_strength: MEDIUM` therefore flags them.
`HIGH` admits only 256-bit ciphers, so `min_strength: HIGH` also rejects
AES-128 suites, including the TLS 1.3 mandatory `TLS_AES_128_GCM_SHA256`;
the example policies use `MEDIUM`, and `pci-compliant.yaml` does not require
forward secrecy, which PCI DSS v4.0.1 does not mandate, nor prohibit LUCKY13
or BREACH by name: a prohibited name also fails on a potential exposure (an
inconclusive or unrun check of that name is reported only under
`vulnerabilities.inconclusive`, not as a prohibited vulnerability detected), and
theirs only says that the server offers CBC suites or compresses HTTP
responses, which PCI DSS allows (confirmed findings still hit the severity
limits). `production.yaml` likewise does not prohibit BREACH by name, since
OWASP and Mozilla Observatory do not fail HTTP compression.
Server cipher preference (`-P`, "Server enforces cipher order") is probed with
ChaCha20 suites offered last, as SSL Labs does: a server with ChaCha20 priority
(it picks ChaCha20 whenever the client lists it first, as github.com does) still
enforces its own order and is not reported as "Client chooses cipher order".
When the accepted suites span several authentication types (a server with RSA
and ECDSA certificates), the order is probed within each type on its own, since
such a server picks its certificate first and then a suite for it (wiz.world
takes the client's first ECDSA suite whenever one is offered, which SSL Labs
reads as client preference); the order is the one every type agrees on.
When the probes disagree (the server neither keeps one choice nor always takes
the client's first suite) or fail, or the server answers with a suite the
probe did not offer (RFC 8446 §4.1.3), the order is reported as undetermined, like
SSL Labs' unknown (`null`) preference: the terminal prints "Cipher order:
undetermined", JSON and XML carry `cipher_order` (`server`, `client` or
`undetermined`; `server_ordered` stays false), and the HTML/CSV Cipher Order
table shows `Undetermined`. A multi-IP scan keeps an order only when every
address reports the same one. Grading, compliance and policy checks do not
take an undetermined order as client preference: only a server-preferred suite
counts as negotiated (the 3DES cap), and none exists without a server order.
As in SSL Labs, no score earns `A+` on its own: an `A` with no rating warnings
becomes `A+` when the server sends HTTP Strict Transport Security with a
`max-age` of at least 180 days (15552000 s). With several addresses every one
must send it (the shortest `max-age` counts). When no HSTS header was seen,
because the HTTP request failed or the target does not speak HTTP (STARTTLS,
RDP, `--mx`), no `+` is awarded.
`--hsts-preload` (opt-in, also turns on the header request) looks the host up
on the HSTS preload list through the hstspreload.org v2 status API. It sends
the scanned hostname (or the `--sni-name` override) to that third party, so
it never runs by default and API scans never request it. The lookup goes
through `--proxy` when it is an HTTP proxy; a SOCKS proxy makes the lookup
inconclusive instead of contacting the service directly. The status is
`preloaded` (directly or through a parent entry with includeSubDomains, shown
as "via"; a host whose own submission was removed or is pending still counts
when a parent covers it, e.g. www.cloudflare.com via cloudflare.com, as
browsers apply the list), `pending`, `not preloaded` (unknown, rejected or removed) or
`inconclusive` (lookup failed, IP literal or local name), in the terminal,
JSON (`http.http_headers.hsts_preload`), XML (`hsts_preload`), CSV and HTML.
When the header asks for preloading and the host is not on the list, an
`INFO` finding says whether the header meets the list's requirements
(`max-age` >= 31536000, `includeSubDomains`, `preload`). Those findings are
`INFO`; a preloaded host gets Observatory's `hsts-preloaded` (+5) in the score. Only the Chromium list is queried;
Firefox, Safari and Edge derive their lists from it.
The HTTP header check (`--headers`) interprets headers as browsers do. A header
value with non-ASCII (obs-text, RFC 9110 §5.5) bytes is kept and decoded
lossily (invalid UTF-8 shows as U+FFFD) instead of failing the check; a
`http.headers.value.non_ascii` warning names the header. Repeated
headers arrive joined with commas: only the first Strict-Transport-Security
and X-Content-Type-Options value counts, X-Frame-Options values form a set
(`DENY, DENY` is DENY) and the last recognised Referrer-Policy token is the
policy. The Observatory score reads a repeated X-Frame-Options or
X-Content-Type-Options header as Observatory does (Node hands it the
comma-joined value), so `DENY, DENY` is `x-frame-options-header-invalid` there. An HSTS header that repeats a directive (two `max-age`, say) breaks
RFC 6797 §6.1 and browsers ignore all of it, so it is graded as an invalid
HSTS header (`HIGH`), reported as not enabled and earns no `A+`.
The header requests reach any server a current browser can open: when the
rustls handshake fails (rustls has no CBC or static-RSA suites), the request
is repeated through OpenSSL offering what Chrome and Firefox offer (TLS 1.2
or 1.3; ECDHE AES-GCM/ChaCha20/AES-CBC-SHA and RSA AES-GCM/AES-CBC-SHA suites;
Chrome's signature algorithms and groups, pinned rather than left to the
OpenSSL build: ECDSA P-256/P-384, RSA-PSS and RSA PKCS#1 with SHA-256/384/512,
and X25519MLKEM768 (OpenSSL 3.5+), X25519, P-256 and P-384),
over the same route (direct, HTTP CONNECT or SOCKS5) with the same request,
caps and certificate checks, and logged as `http.headers.openssl_fallback`. A
server that only offers TLS 1.0/1.1, DHE, 3DES or RC4, or can only sign with
SHA-1 (Chrome 117+, RFC 9155) or SHA-224, which no current browser accepts,
still has no header grade.
An enforced CSP `frame-ancestors` directive replaces X-Frame-Options,
and `'unsafe-inline'` is not reported in a CSP source list that also has a
nonce, a hash or `'strict-dynamic'` (CSP3 ignores it there). `'unsafe-inline'`
costs points only when it lets inline script run (script-src-elem/-attr,
script-src or default-src, and no other policy in the response blocks it);
allowing only inline style is an `INFO` finding, as Mozilla Observatory scores
it neutral. `Access-Control-Allow-Origin: *` (a public resource, neutral on
Observatory) and its combination with `Access-Control-Allow-Credentials: true`
(which browsers refuse, so credentials are never exposed) are `INFO` findings
too. `X-XSS-Protection` costs no points either (Observatory v2 dropped the
test): an enabling value such as `1; mode=block` is an `INFO` finding that
recommends `0` or removing the header (OWASP). Redirects are
followed like securityheaders.com and Mozilla Observatory do: up to 10
301/302/303/307/308 hops, https only. Content headers (CSP, X-Frame-Options,
Referrer-Policy, Permissions-Policy, COOP/COEP/CORP, X-Content-Type-Options)
are graded on the final response and cookies on every response of the chain
(a browser keeps them all); HSTS is judged on the first
response of the scanned host (RFC 6797 §8.1), so HSTS set only after a redirect
does not count. A redirect to another host is resolved, refused when it points
to a private or local address without `--allow-private` (or outside an
`--allow-cidr` range), pinned to the checked address, and sent without `--reqheader`, `--basicauth` or the `--mtls`
certificate. The chain (status and target without userinfo, query or fragment
per hop, and why a hop was not followed: loop, too many redirects, not https,
invalid Location, private address, fetch failed) is in every output format as
`redirect_chain`; grading then uses the last response fetched. The server-clock
check adds a cached response's `Age` to its `Date` (RFC 9111 §5.1): a CDN cache
hit carries the origin's generation time, so `Date` alone is not clock skew.
Without a usable `Date` header the clock is not compared: `datetime_check.synchronized`
is `null` (CSV `N/A`), not `false`.
Cookies and the cross-origin policies count toward the header score the way
Mozilla HTTP Observatory v2 scores them. Observatory's single cookie result,
the most serious one, becomes one `Set-Cookie` finding that names the cookie
and the Observatory test: a session cookie (name containing `sess` or `login`)
without `Secure` and no HSTS is `CRITICAL` (-40 on Observatory), without
`HttpOnly` `CRITICAL` (-30), a cookie without `Secure`, an invalid SameSite or
`SameSite=None` without `Secure`, and an anti-CSRF cookie without SameSite are
`HIGH` (-20), a session cookie without `Secure` behind HSTS is `MEDIUM` (-10)
and another cookie without `Secure` behind HSTS is `LOW` (-5). HSTS counts when
Observatory's HSTS test passes: the first response sends a valid header with a
`max-age` of at least six months (15552000 s) or the host is preloaded (known
with `--hsts-preload`). Cookies only missing SameSite, and
`__Host-`/`__Secure-` cookies that break their prefix rules (browsers reject
them), are `INFO`. A Cross-Origin-Resource-Policy, -Opener-Policy or
-Embedder-Policy value browsers do not recognise (tokens are case-sensitive; a
repeated header is not one token) is `LOW` (-5 on Observatory); an absent one
costs nothing.
The header score and grade are Mozilla HTTP Observatory v2's
(`http.http_headers.score`, `grade`, and the per-test results in
`observatory_tests`; the terminal, CSV and HTML reports list them as
"Observatory Tests", since a deduction such as subresource integrity or
redirection raises no header issue). Each Observatory test reports one result with its exact
modifier: CSP (missing -25, `'unsafe-inline'`/broad script sources -20,
insecure scheme -20, `'unsafe-eval'` -10, `default-src 'none'` +10, otherwise
+5; a passing policy that repeats `report-uri` or `report-to` gets
`csp-implemented-but-duplicate-directives`, 0), cookies (-40 to +5), Referrer-Policy (private +5, unsafe or invalid -5),
HSTS (missing or invalid -20, under six months -10, preloaded +5; a header
sent over a certificate that does not verify is ignored, as browsers ignore it
(RFC 6797 §8.1): `hsts-invalid-cert` -20 and a `HIGH` finding),
X-Content-Type-Options (-5), X-Frame-Options (missing or invalid -20,
DENY/SAMEORIGIN or CSP `frame-ancestors` +5), CORP (same-site/same-origin +10,
invalid -5), COOP (same-origin, same-origin-allow-popups,
noopener-allow-popups +10, invalid -5), COEP (require-corp, credentialless
+10, invalid -5) and CORS (`Access-Control-Allow-Origin` echoing the origin
with `Access-Control-Allow-Credentials: true` -50, otherwise 0). CORS is read
from a separate preflight sent like Observatory's: `OPTIONS` to the final URL
with `Origin: https://http-observatory.security.mozilla.org` and
`Access-Control-Request-Method: GET` (same `--sni-name`, `--proxy` and SSRF
rules as redirects; a failed or non-2xx preflight counts as no CORS, and a
redirected preflight is not followed). Observatory v2 no longer reads
`crossdomain.xml` or `clientaccesspolicy.xml`, and neither does CipherRun. The
live Observatory never reports the -50 (a bug in how it reads back the
`Origin` it sent), so origin-reflecting sites such as httpbin.org score 50
points lower here; CipherRun follows Observatory's test as written. The score starts at 100; bonuses count only when
the penalties leave at least 90, so it can exceed 100, and it never goes below
0. Grades follow Observatory's chart: A+ from 100, A from 90, A- 85, B+ 80,
B 70, B- 65, C+ 60, C 50, C- 45, D+ 40, D 30, D- 25, F below. The findings
above stay as an informational list and do not change the score. Differences
from Observatory: HSTS is judged on the scanned host's first HTTPS response
(Observatory reads the response after redirects); the graded page's body is read
up to 2 MiB for `subresource-integrity` and its `<meta http-equiv=
"Content-Security-Policy">` and `<meta name="referrer">` tags (not through a
`--proxy` tunnel, used with `--sni-name` or SOCKS, where the page counts as
empty); registrable domains come from the full Public Suffix List (Observatory
skips its private section, e.g. `github.io`); `hsts-preloaded` needs
`--hsts-preload`. Cookies come from the HTTPS redirect chain, as on
Observatory, whose cookie jar belongs to the HTTPS session (the plain-HTTP
route has a jar of its own that the test never reads, and its robots.txt and
CORS requests store no cookies); sites that set cookies by visitor region,
such as consent-gated analytics, can still differ.
The `redirection` test is Observatory's: `http://<host>/` is requested on
port 80 of the scanned address (the `--sni-name` host when set), and up to 10
http or https redirects are followed, each bounded by the request timeout;
another host is resolved, refused when private or local without
`--allow-private` or a covering `--allow-cidr`, and pinned to the checked address. No answer anywhere on the
route is `redirection-not-needed-no-http` (0); no redirect is
`redirection-missing` (-20); a final http URL `redirection-not-to-https` (-20);
an http first redirect `redirection-not-to-https-on-initial-redirection` (-10);
a first redirect to https on another host `redirection-off-host-from-http`
(-5); an https hop whose certificate does not verify
`redirection-invalid-cert` (-20); otherwise `redirection-to-https` (0). Only
a certificate error is retried without verification, and only for the hop
that failed (Observatory restarts the whole route; the route and result are
the same); any other failure counts as no answer. With `--hsts-preload`,
every host on the route is looked up on the preload list (the host itself, or
a parent entry with includeSubDomains, like Observatory's bundled-list check)
and a route whose hosts are all preloaded is
`redirection-all-redirects-preloaded` (0). Without the flag no host counts as
preloaded, so a preloaded host that redirects to another host (e.g. apex to
`www`) scores -5 here and 0 on Observatory. The test is left out when a redirect points to a private
address. Behind a SOCKS `--proxy` every hop tunnels through it (the scanned
host to the scanned address, another host to its checked address, by name
under `socks5h://`). Behind an HTTP `--proxy` the scanned host's hops (http
and https) open a CONNECT tunnel to the scanned address when `--ip` or
`--sni-name` is set, like curl's `--proxytunnel --connect-to`: an
absolute-form `GET http://<ip>/` would make the proxy send the address as
`Host` (RFC 9112 §3.2.2) and miss the virtual host. A proxy that refuses
CONNECT to port 80 (Squid's default `SSL_ports` rule) then makes the route
look like no HTTP site; the `http.headers.redirection.fetch_failed` log event
carries the proxy's answer. Otherwise the HTTP proxy resolves the hosts
itself. Without a proxy the scanned host's hops connect to the scanned
(`--ip`) address.
`Set-Cookie` attributes are read as browsers do (RFC 6265 §5.2, RFC 6265bis):
names are case-insensitive, `Secure` and `HttpOnly` ignore any value
(`Secure=true` is Secure), a repeated attribute keeps its last value and an
unknown `SameSite` value counts as no SameSite.
`--no-check-certificate` grades as if the certificate were trusted (SSL Labs'
"trust ignored" grade) but the report keeps the real expiry, hostname and
trust status, so an expired or untrusted certificate is never shown as valid.
Only trust problems are ignored: a weak key (RSA below 2048 bits caps at `B`,
below 1024 or exponent 1 fails), an MD2/MD4/MD5 signature (fails) and an
incomplete chain still cap the grade.
The certificate phase sends one TLS 1.2 ClientHello that requests
`status_request` and `signed_certificate_timestamp`
(`certificate.server_flight.probe`). It feeds OCSP stapling detection and the
Certificate Transparency check: SCTs are counted from all three RFC 6962 §3.3
channels (embedded in the certificate, the TLS extension, the stapled OCSP
response), and the leaf's "Cert Transparency" reads `Yes (certificate, TLS
extension, OCSP)` for whichever channels delivered one, as SSL Labs counts any
channel. Per-channel counts, base64 log IDs and the logs' operator and
description are in `certificate_chain.sct_delivery` (JSON and XML); the
terminal prints "SCT Sources" and "SCT Logs" lines. Log names come from a
bundled snapshot of Google's v3 all-logs list (`data/ct_log_list.json`,
refreshed by `scripts/update-ct-log-list.sh`); a log missing from it keeps its
base64 ID and `null` operator/description.
Servers that only offer TLS 1.3 fail that probe. Their SCT channels are then
read from one OpenSSL handshake offering both extensions
(`certificate.sct.probe`): in TLS 1.3 the SCT list and the stapled response
travel in the leaf's entry of the encrypted Certificate message. Only when
that handshake fails too are the TLS-extension and OCSP SCT channels reported
as not checked (`null`, "No (TLS extension and OCSP not checked)" when the
certificate has none). The same handshake feeds OCSP stapling detection on
TLS 1.3-only servers, whose staple is encrypted and invisible to the
pre-handshake capture; that capture remains the fallback only when both
probes fail.
OCSP now uses the same injectable URL-validation boundary as CRL, so its full
validated HTTP flow is tested against a signed loopback responder without
relaxing production URL validation or making external network requests.
OpenSSL certificate-fetch and BEAST probe events retain the active scan-phase
span while their blocking work runs on Tokio's worker pool.
Set `CIPHERRUN_LOG_FORMAT=json` to emit newline-delimited JSON; text is the
default. This setting applies to both the CLI and standalone worker. Any other
value (a typo such as `jsn`) keeps text logs and prints a
`logging.format.unknown` warning on stderr, as an invalid `RUST_LOG` directive
does. With JSON logs every stderr line stays a JSON event, so a failed command
is explained by the `error` field of its failure event instead of an
`Error:` line, including a flag rejected before logging starts (one
`cli.failed` event).
Every failed command prints `Error: <reason>` on stderr, besides the
structured event with its stable `error_code`: conflicting flags, a refused
private or local target (the message names `--allow-private`), a policy, API,
monitor or database config that cannot be read or parsed (with the parser's
line and column), and a database that cannot be reached. Secrets are redacted
before printing: URL credentials (`postgres://***@host`), `password`, `token`,
`secret`, `api_key`, `webhook` and `auth` style values (even in a quoted
config line) and `Bearer` tokens become `***`; control characters other than
line breaks are escaped, and the text is capped at 1024 characters. The same
redacted reason is the `error` field of the failure event (`cli.failed`,
`cli.command.failed`, `cli.operation.failed`, `cli.starttls_only.failed`) in
JSON logs, where stderr stays one JSON event per line and no `Error:` line is
printed, in the `--logfile` file and in the OTLP export (each event is recorded on
a span, which the export needs: `cli.command`, `cli.operation`,
`cli.starttls_only`, or a `cli` span holding only `cli.failed`). Text logs leave the field out on
stderr only, so the reason is stated once there, on the `Error:` line.
The failure event is a `WARN` when the caller's own input or configuration
caused it (`error_code` `invalid_input` or `configuration_error`: conflicting
flags, a refused target, an unknown config key), as `scan.workflow.failed`
logs the same failure, and an `ERROR` for every other failure, so alerting on
ERROR events does not page for a mistyped command.
Text output escapes control characters in event fields and messages so
untrusted CR, LF, and terminal escape sequences cannot inject log lines or
terminal control sequences; JSON output uses JSON escaping. Tests cover both
record-ending newlines and escaped interior newlines.
Log writes use a bounded background writer and flush on process shutdown. If its
queue fills, low-priority log events may be dropped rather than blocking scans;
the writer guard remains alive for the full command/worker lifetime.
If the drop-monitor thread cannot start, initialization emits a warning and
the accumulated drop count is still reported during shutdown.
The CLI and standalone worker install a panic hook before argument parsing; it
emits a sanitized `process.panic` event (or fixed stderr fallback before logger
initialization) with the source line, never the panic payload. Applications
embedding the library can opt in with `logging::install_safe_panic_hook()`.
The API emits `api_server.background_tasks.shutdown` with duration, task count,
failure count, and completion outcome after joining its background tasks;
individual failed tasks retain their own categorized error events. If the task
owner is dropped before graceful shutdown, `api_server.background_tasks.drop_cleanup`
records whether a shutdown signal was sent and whether the executor cleanup could
be scheduled in the active Tokio runtime. Background tasks spawned through the
shared Tokio helper retain both the active tracing subscriber and span across
worker threads. The executor, job-retention, and rate-limit cleanup tasks inherit
the server's current tracing context.
Queued scan jobs propagate W3C `traceparent` into the worker's `scan.job` span;
tests verify trace ID continuity and a structured warning when the tracing layer
cannot accept the parent context.
`scan_job.task.join_failed` classifies unexpected task panics and cancellations
with stable error codes and an outcome; its structured event omits the panic
payload. Parallel mass-scan tasks inherit the command span; join failures use
the same safe categorization and return a fixed error message without exposing
panic payloads or target names in the diagnostic event.
Monitoring logs inventory loads, manual additions, allowlisted CT discovery
counts, scan outcomes, and per-channel alert delivery outcomes without logging
the monitored hostnames. Its `monitor.started` event follows inventory and
configuration readiness. Signal-handler setup/runtime failures emit categorized
events, and a setup failure resets the daemon's running state.
Target-validation and certificate-fetch failure events include elapsed scan
duration and categorized errors without logging the monitored target.
When idle, a shutdown request wakes the scheduler immediately instead of waiting
for the next poll tick; an active scan cycle finishes before `monitor.stopped`.
Each monitor check fetches the certificate of every address the domain
resolves to (at most four at once, dropping an IPv4/IPv6 family this host
cannot reach, as a scan does) and keeps a baseline per address, so a load
balancer or CDN whose backends serve different certificates does not flap
change alerts between them. A change alert compares an address with its own
baseline; a newly seen address alerts only when its certificate is new to the
domain. Certificates are compared by their encoding too: a different
certificate under the previous one's issuer and serial number (which RFC 5280
§4.1.2.2 makes unique per CA) is a Critical change, a forgery or a misissuance.
Expiry alerts follow the earliest-expiring certificate among the
addresses, and an address whose certificate cannot be retrieved raises a scan
failure naming it while the others are still checked.
Each address's chain is also validated with the scanner's validator (trust
against the platform stores and `--add-ca`, hostname, signatures, key sizes,
serverAuth EKU, name constraints, not-yet-valid or expired intermediates),
after completing a chain that is missing intermediates through AIA as browsers
do. A chain clients would reject raises a `validation_failure` alert (High)
listing its High/Critical issues, "N of M addresses" when only some backends
fail; it is deduplicated like the other alerts. The leaf's own expiry is left
to the expiry alerts. `[monitor.thresholds] on_validation_failure = false`
turns these alerts off. With `--phone-out` the monitor also looks each
address's leaf up over OCSP/CRL, as a scan does (SSRF-guarded, time-bounded):
a revoked leaf adds "Certificate revoked (OCSP/CRL)" to the
`validation_failure` alert, which resolves once the certificate is replaced;
an unconfirmed status or a failed lookup (WARN
`monitor.revocation.lookup_failed`) raises nothing. Without `--phone-out`
revocation is not checked.
The monitor resolves and connects like a scan with `-4`/`-6` (only that address
family), `--resolvers`, `--allow-private` and `--allow-cidr`, and trusts the
extra roots of `--add-ca` (checked at startup) for a private CA. Any other scan
flag given with `--monitor` (for example `--proxy`, `--sni-name`, `--starttls`
or the timeouts, which its certificate fetch cannot apply) is rejected instead
of being ignored; `--test-alert` takes only the monitor, logging and colour
flags.
`--test-alert` prints why a channel failed (`HTTP 404`, `connection failed`,
`request timed out`, or the SMTP relay's reply) next to its `error_code`,
never the webhook URL or the response body. A channel with `send_resolved`
(PagerDuty, Teams and webhooks by default) gets the test alert's resolved
notification right after it, so the test leaves no PagerDuty incident open.
The monitor keeps its state (the certificates last seen per address) in memory,
so a restart takes a fresh baseline; `monitor.database_url` is not used yet and
only logs a `monitor.configuration.field_ignored` warning.
Email alerts connect like Prometheus Alertmanager: `smtp_port = 465` uses
implicit TLS (RFC 8314), any other port requires STARTTLS while `use_tls` is
true (the default), and `use_tls = false` sends plaintext, which is only
accepted to a loopback `smtp_server` so the SMTP password never crosses the
network in the clear.
`username` and `password` are optional: without a username the alert is sent
without SMTP AUTH (Alertmanager's behaviour without `smtp_auth_username`), for
a local relay that offers no AUTH; a password without a username is rejected.
Slack alerts send `&`, `<` and `>` from scan data (certificate issuer, serial,
change descriptions, errors) as HTML entities, as Slack requires, so a
monitored server cannot plant `<!channel>` mentions or `<url|label>` links in
an alert; email bodies HTML-escape the same fields. Microsoft Teams cards
render Markdown, so the same fields are sent with Markdown punctuation
backslash-escaped and `&`, `<`, `>` as entities: a `[renew now](https://…)`
issuer or `**bold**` text shows literally instead of as a link or formatting.
PagerDuty events cut the summary to the Events API v2 limit of 1024 characters
(longer ones are rejected with HTTP 400), ending it in `…`; the full scan
error stays in `custom_details`.
Alerts are deduplicated per channel: a channel that fails (an SMTP relay or
webhook that is down) is sent the alert again on the next scan, while the
channels that already delivered it stay quiet for the dedup window. A
certificate change whose alert misses any channel is not lost: the previous
baseline is kept (`monitor.certificate_change.baseline_retained`) and the next
scan alerts the channels that missed it.
When a check of every address no longer raises a scan failure, validation
failure or expiry band that was alerted (the service is back, the chain is
fixed, the certificate was renewed or moved to another band), the monitor
sends a resolved notification, as Prometheus Alertmanager does with
`send_resolved`: PagerDuty gets an Events API v2 `resolve` event with the
trigger's `dedup_key`, so the incident closes; the webhook payload carries
`"status": "resolved"`; Slack, Teams and email get a green `RESOLVED` message.
Each channel takes `send_resolved = true/false`; the defaults are
Alertmanager's (PagerDuty, Teams and webhook on; Slack and email off). A
check that missed an address resolves nothing, a failed resolution is retried
on the next check, and a condition that returns after resolving alerts at
once instead of waiting out the dedup window. Certificate changes are events
and are never resolved.
The scheduler marks due domains in progress before dispatch and excludes them
from overlapping cycles, then schedules their next scan only after completion.
Scheduler tests also cover the `Default` constructor and windows whose duration is
representable but whose resulting UTC timestamp overflows the calendar range.
Scan comparison lookup tests cover SQLite query failures and exercise PostgreSQL
lookups plus missing-table error mapping in the CI PostgreSQL service.
Vulnerability summaries omit severity, inconclusive-review, and skipped-check
sections when those categories are empty.
Cipher enumeration excludes QUIC and retains an empty summary for a TLS protocol
when its loopback endpoint refuses the connection.
Each protocol row carries `ciphers_count`, the number of suites the cipher
phase accepted for it, and `preferred` on the highest supported version, which
is what a client offering every version negotiates. No row is preferred when a
higher version is inconclusive or was not probed.
SSLv2 suites are enumerated from a single SSLv2 CLIENT-HELLO offering every
SSLv2 cipher kind: the SERVER-HELLO lists all kinds the server shares (SSLv2
has no server choice), reported with their 3-byte hexcodes (`0700c0` for
DES-CBC3-MD5) and never as server-ordered. SSLv2 support detection offers the
same nine kinds, so a server limited to DES-CBC3-MD5 is no longer reported as
not supporting SSLv2.
Early Data fixtures also exercise TLS 1.2-only servers, empty probe-address lists,
and connection-refusal outcomes without external network access.
TLS 1.3 0-RTT acceptance is reported as a potential exposure, not a confirmed
replay: each resumed probe uses a distinct single-use ticket, so servers with
RFC 8446 anti-replay (for example OpenSSL's default) accept both probes yet reject
a reused ticket. For the same reason no probe outcome is read as anti-replay
protection: a server that accepts 0-RTT on one resumed probe and declines it on
the other (for example one issuing a single ticket per handshake) is still a
potential exposure, and one that declines both is inconclusive.
The reported `max_early_data_size` is read from the server's
session ticket instead of a fixed 16384-byte estimate.
A server that does not offer TLS 1.3 is Not vulnerable to 0-RTT replay (early data exists only in TLS 1.3), also when the rustls-based 0-RTT probe cannot handshake with it at all (TLS 1.2 CBC- or DHE-only servers); the result stays inconclusive only when the TLS 1.3 protocol probe is itself inconclusive. The 0-RTT probes offer the ML-KEM groups after the classical ones, so a server that accepts only X25519MLKEM768 is measured too.
Session resumption on the protocol rows is probed once per mechanism and row,
every handshake pinned to that row's protocol: session-ID caching by resuming a
session with tickets disabled (`null` on TLS 1.3, which has no session-ID
resumption), and tickets by resuming a session that holds a ticket the server
issued (RFC 5077 on TLS 1.2 and earlier, a NewSessionTicket on TLS 1.3). A
server issuing TLS 1.3 tickets but no TLS 1.2 ones (`openssl s_server
-no_ticket`) therefore shows tickets only on its TLS 1.3 row. On direct TLS targets the ticket probe sends one `HEAD /`
request so servers that send TLS 1.3 tickets only with their next write (Google,
Cloudflare) issue them. Each probe closes with close_notify, and a mechanism
whose probe cannot connect is reported as unknown (`null`), not unsupported.
The resumption handshakes offer every suite the local OpenSSL has at security
level 0 (anonymous, NULL, IDEA, SEED and DSS suites included), so a server
limited to such suites gets a resumption verdict instead of `null`.
The terminal "Protocol Features" block lists, per supported protocol, the same
row values as JSON/XML/HTML: heartbeat extension, secure renegotiation, session
ID caching and session tickets, each Yes/No (Supported/Not supported for
renegotiation) or "Not measured" for `null`; renegotiation and session-ID
caching read "N/A (TLS 1.3)" on TLS 1.3, which has neither. TLS 1.3 servers
answer the heartbeat extension in the encrypted EncryptedExtensions (RFC 8446
section 4.2, IANA "CH, EE"), so a ServerHello probe cannot see it: the TLS 1.3
heartbeat is not probed, stays `null` in JSON, is left out of XML and reads
"Not visible (encrypted in TLS 1.3)" in the terminal, CSV and HTML. Heartbleed
is a TLS 1.0-1.2 probe (the OpenSSL versions it affects have no TLS 1.3), and a
TLS 1.3-only server is not vulnerable.
Heartbleed, CCS injection, Ticketbleed, CRIME and both renegotiation findings
are also Not vulnerable when the server refuses TLS 1.0-1.2 with another
alert (an X25519MLKEM768-only server answers `handshake_failure`, since no
TLS 1.2 group is left) but the protocol scan conclusively found TLS 1.3 and
nothing older; when only vulnerability checks were requested, the protocol
scan runs for this purpose. The rule lives in `VulnerabilityScanner`, so the
API and library callers get the same verdicts as the CLI.
Heartbleed, CRIME, renegotiation, TLS_FALLBACK_SCSV and combined-GREASE probes
offer AEAD and ECDSA suites plus supported_groups/signature_algorithms, so
ECDSA-only or GCM-only TLS 1.2 servers (for example github.com and
microsoft.com) receive a conclusive verdict instead of an inconclusive one.
Every vulnerability probe sends the target hostname, or the `--sni-name`
override, as TLS SNI (ROBOT, CRIME, CCS injection, Ticketbleed, Lucky13, the
POODLE variants, CVE-2016-2107, renegotiation, Winshock, 0-RTT and the TLS
handshake after STARTTLS in the STARTTLS injection check included), and GREASE negotiates STARTTLS first like the other detectors.

Probes that only need a completed handshake (the TLS 1.2 support probe, client-initiated renegotiation, Ticketbleed, BREACH, the TLS stage of the STARTTLS injection check, the CVE-2016-2107 AES-CBC check, the Winshock fingerprint, the delegated-credential probe and the client-CA fallback handshake) offer every
suite OpenSSL can negotiate at security level 0, so a server limited to TLS 1.0/1.1,
SHA-1 handshake signatures, a 1024-bit DH group, anonymous or NULL-encryption suites gets a verdict
instead of a handshake the local OpenSSL policy refuses.
These probes, the Logjam DHE probes and the certificate-phase cipher
handshakes also accept servers without RFC 5746 secure renegotiation, which
OpenSSL 3 refuses by default ("unsafe legacy renegotiation disabled"): on such
a server (OpenSSL 1.0.1f without renegotiation_info) CVE-2016-2107 used to
report "does not support AES-CBC", Logjam missed its 512-bit DH group and
Ticketbleed and BREACH were inconclusive. The CVE-2016-2107 check reads a
DH group below OpenSSL's 512-bit floor (dh480.badssl.com) as an AES-CBC suite
the server chose, not as a refusal; only a TLS alert means the server has no
AES-CBC suite, and other local failures are inconclusive. The TLS 1.2 support
probe counts the server's ServerHello: a server that demands a client
certificate (OpenLDAP `TLSVerifyClient demand`) and fails the handshake after
it still supports TLS 1.2.

JA3S fingerprints the server's answer to a TLS 1.3/1.2 hello with modern
suites. A server that refuses it (an alert or a close: TLS 1.0-only, 3DES-only,
DHE-only servers) is asked again with a TLS 1.2-and-older hello that also offers
CBC, DHE, static RSA, 3DES, RC4, NULL and anonymous suites, and its JA3S is the
fingerprint of that answer. A server refusing that one too is asked a third
time with a TLS 1.3 hello offering only post-quantum groups (X25519MLKEM768
key share), which an X25519MLKEM768-only server answers. A server refusing all
three has no JA3S; the scan logs `fingerprint.refused` at INFO with the alerts
received, not a WARN parse error.

TLS_FALLBACK_SCSV on a TLS 1.3-only server is not vulnerable ("no fallback possible", as testssl.sh reports; TLS 1.3 has its own downgrade sentinel, RFC 8446 §4.1.3); a server offering a single older protocol stays inconclusive, as in SSL Labs ("requires at least two protocols").

Each GREASE probe (cipher suites, extensions, supported groups, combined) that the server refuses is repeated without its GREASE values: only a server that accepts that control hello is reported as rejecting GREASE (RFC 8701); one that refuses both is inconclusive. A TLS 1.3-only server answers every TLS 1.2 hello with protocol_version, so when the control hello gets that alert the category is probed again with hellos offering TLS 1.3 (supported_versions, an x25519 key share and the TLS 1.3 suites), as testssl.sh sends GREASE in the server's highest protocol. Every GREASE hello, and the baseline handshake that precedes them (that same combined hello without GREASE values, as testssl.sh first checks a normal hello), offers legacy suites as well (CBC, DHE, static RSA, 3DES, RC4, then NULL-encryption and anonymous suites) and lets the server pick its own version, so a server limited to TLS 1.0/1.1, CBC, DHE, NULL or anonymous suites gets a GREASE verdict instead of a failed baseline. Raw probes read a ServerHello that shares its record with the following handshake messages (rustls, BoringSSL), which RFC 5246 §6.2.1 and RFC 8446 §5.1 allow, instead of rejecting it as malformed; JA3S reads it too.
The Opossum check (CVE-2025-49812, "universal TLS desynchronization") is the
one `-U` probe that leaves the scanned port: it sends `GET /` with
`Upgrade: TLS/1.0` and `Connection: Upgrade` to cleartext port 80 of the
scanned addresses (the `--sni-name` override as `Host`, an IPv6 literal in
brackets and a port other than 80 appended, through `--proxy` when set). It reports vulnerable only when port 80 answers `101 Switching
Protocols` (or `426 Upgrade Required`) naming a `TLS/x` upgrade while the
scanned port serves implicit TLS, i.e. the RFC 2817 upgrade a man-in-the-middle
needs to desynchronize HTTP responses. Any other HTTP reply, or a refused port
80, is a not-vulnerable verdict that quotes the status line; a timeout or a
non-HTTP reply is inconclusive, and STARTTLS targets are not tested. Only the
HTTP pairing is probed (FTP/POP3/SMTP pairs are not). Earlier releases used
this finding ID for a CVE-2022-0778 handshake-timing heuristic; that OpenSSL
bug cannot be detected remotely without crashing the peer, so the heuristic
was removed.
For STARTTLS services and `--mx` on port 465 the ALPN report gives no
HTTP/2, SPDY or "enable ALPN" advice (a mail or directory server serves no
HTTP; testssl.sh skips its ALPN/HTTP2 check for STARTTLS).
The ALPN probes (h2, http/1.1, SPDY) and the HTTP/3 request send the
`--sni-name` override too, and HTTP/3 also uses it as the request authority;
so do the client simulations and the JA3S and JARM fingerprint probes. An
IP-literal target without an override sends no SNI, as a browser would, except
in JARM, whose spec ClientHellos always carry the target as SNI. The
`--pre-handshake` (and `--ocsp` fallback) capture follows the same rule.
`--starttls-injection` probes the protocol named by `--starttls smtp`, `imap`
or `pop3` on any port; without one it infers the protocol from the port (25,
587, 143, 110) and reports other ports as not applicable. `-U` and `--full`
(and `--fast`) also run it when the scan negotiates SMTP, IMAP or POP3
STARTTLS, as testssl.sh's `-U` does for `--starttls`.
It pipelines a command behind STARTTLS; once the server accepts STARTTLS it
completes the TLS handshake and waits for an unprompted reply inside TLS,
which is how CVE-2011-0411 servers answer the injected command (a reply in
plaintext after the STARTTLS acceptance also counts). Accepting STARTTLS and
then failing the handshake is inconclusive.
`--winshock` (also run by `-U` and `--full`) checks MS14-066 / CVE-2014-6321
with the evidence testssl.sh uses: a TLS 1.3 handshake, a negotiated suite no
affected Schannel build implements (ChaCha20, Camellia, ARIA, CCM), or
acceptance of the TLS 1.2 RSA/DHE-RSA AES-GCM suites that MS14-066 added
(0x009C-0x009F) rules the server out. Anything else is inconclusive, never
vulnerable: the flaw cannot be confirmed remotely without exploiting it. Like
every probe, it runs once per address: a multi-IP target gets one scan per
address and the per-address verdicts are merged worst-case, so one
Schannel-looking address keeps the result inconclusive. The former
malformed-ClientKeyExchange probe was removed because patched and unpatched
stacks answer it the same way.
ROBOT offers TLS 1.2 with RSA key exchange (previously TLS 1.0 only), sends the
five PKCS#1 test vectors from the ROBOT paper encrypted with the server's public
key (raw byte patterns such as all-0xff exceed the modulus and created false
oracles on patched OpenSSL), writes the second flight with the negotiated record
version, and reports servers that refuse every RSA key-exchange suite as not
vulnerable. Over SSL 3.0 the ClientKeyExchange carries the encrypted premaster
secret without TLS's two-byte length (RFC 6101 §5.6.7.1), as testssl.sh sends
it; the prefixed form made an SSL 3.0-only server answer every vector alike and
the result inconclusive. Like robot-detect, it compares how the server ends the connection
as well as its alerts: a vector answered by a timeout, a close without alert or
a reset while another gets an alert is an oracle when each vector answers the
same way in both rounds; a vector not answered in both rounds, or never
answered, keeps the result inconclusive instead of not vulnerable. A ROBOT finding lists every vendor CVE from robotattack.org
(CVE-2017-6168 F5, CVE-2017-17382 Citrix, CVE-2017-13099 wolfSSL, CVE-2012-5081
Java JSSE and the rest), because the oracle does not reveal which stack answered.
LOGJAM treats a refused
DHE offer as "no weak DH", skips DHE suites the bundled OpenSSL cannot offer,
and recognises sub-512-bit groups ("modulus too small") as weak DH. When the
OpenSSL DHE handshake is refused or fails without a verdict, a raw hello
offering every DHE suite (3DES, DES, SEED, RC4 and export DHE included) reads
the DH prime from the ServerKeyExchange, so a server with only legacy DHE
suites, or an SSL 3.0-only server (whose SSL 3.0 ServerHello the bundled
OpenSSL refuses; OpenSSL 1.0.2 `s_server -ssl3`), gets a measured verdict
instead of an inconclusive one, and the measured suite is listed among its
DHE suites.
DROWN's SSLv2 probe reports a close or reset after the SSLv2 CLIENT-HELLO as
"SSLv2 not supported" (matching the protocol phase); only an idle peer is
inconclusive. Like the protocol phase, it offers all nine SSLv2 cipher kinds,
so a server limited to one such as EXP-RC4-MD5 answers SERVER-HELLO instead of
an SSLv2 ERROR.
"Export ciphers enabled" requires the SSLv2 SERVER-HELLO answering the
export-only CLIENT-HELLO to list a cipher: OpenSSL before 1.0.2f with SSLv2
ciphers disabled answers with an empty list (still DROWN-exploitable through
CVE-2015-3197, so still vulnerable) and no longer gets the export claim.
Heartbleed reports a server that negotiates the heartbeat extension and then
silently discards the oversized request (RFC 6520 behaviour of patched
implementations) as not vulnerable instead of inconclusive, and a server that
answers every TLS 1.0-1.2 hello with a protocol_version alert (TLS 1.3-only) as
not vulnerable, as testssl.sh does. Its TLS 1.0, 1.1 and 1.2 probes must all
end in an answer for "not vulnerable": a protocol whose probe failed (no
answer before the timeout, a connection failure, a reset a throttling backend
kept, an unreadable reply) makes a clean result inconclusive, naming the
protocol; a protocol the server declines (any alert, a close, its own reset)
leaves nothing to test. A clean result names the versions the server
negotiated ("over SSLv3" for an SSL 3.0-only server, which answers every TLS
hello in SSL 3.0), not the TLS versions offered.
The Heartbleed request record has an honest length (type and payload_length
only; the oversized claim is the payload_length), and the answer is read past
the server's remaining handshake records and may span several records, so a
real OpenSSL 1.0.1f server is reported vulnerable. A server whose highest
protocol is SSL 3.0 answers those hellos in SSL 3.0, and OpenSSL 1.0.1 accepts
heartbeats there too, so an SSL 3.0 heartbeat answer counts (testssl.sh probes
SSL 3.0 as well; an SSL 3.0-only OpenSSL 1.0.1f used to be "not vulnerable").
CCS injection (CVE-2014-0224) sends a TLS 1.2 ClientHello with the broad
probe suites and requires a ServerHello before injecting (an alert to the hello
is inconclusive, not "not vulnerable", except a protocol_version alert: a
TLS 1.3-only server is not vulnerable, as in testssl.sh). An alert to the premature CCS is a
rejection; silence draws a second CCS, and a bad_record_mac / decryption_failed
answer to it (the server switched to keys from an empty master secret) is the
vulnerable verdict, as in testssl.sh. A CCS record from the server is not
evidence. Verified against OpenSSL 1.0.1f (vulnerable) and 1.0.2 (not).
Lucky13 and the POODLE-variant CBC prerequisite check probe CBC suites by wire
ID instead of an OpenSSL handshake, so a 3DES-only server (3des.badssl.com) is
no longer reported as lacking CBC. They offer all 187 TLS CBC suites testssl.sh's
LUCKY13 check offers (AES, Camellia, ARIA, SEED, IDEA, 3DES, DES and RC2, with
export, anonymous, static (EC)DH, DSS, PSK, SRP and Kerberos key exchange), in
two ClientHellos of at most 127 suites (servers such as old Cisco ASAs fail a
hello with 128 or more), so an export- or DSS-only CBC server is a Lucky13
potential exposure and leaves the POODLE variants inconclusive when no testable
family is accepted, instead of "server does not support CBC cipher suites".
SWEET32 covers every 64-bit block cipher suite testssl.sh checks (3DES, IDEA,
DES and RC2, 45 IANA suites), not only 3DES: an IDEA-only server has the same
birthday bound. RC4 offers all 22 IANA RC4 suites (DHE-DSS, PSK, Kerberos and
export ones included) and NULL all 24 NULL-encryption suites testssl.sh checks,
PSK, GOST and the RFC 9150 TLS 1.3 integrity-only TLS_SHA256_SHA256 and
TLS_SHA384_SHA384 (offered in a TLS 1.3 ClientHello) included. The RC4, NULL
and SWEET32 checks first offer the whole suite
family in one ClientHello per protocol and probe suites one by one only when
the server accepts one, so a server without them costs one connection per
protocol.
When the protocol scan (the scan's own, or the one `-U`/`--full` runs first)
found a version refused, a weak-cipher probe in that version that gets no
answer (a server that resets or closes every TLS 1.0 hello) is a refusal, not
an inconclusive probe, so RC4, NULL, SWEET32, FREAK, Logjam's export-DH probe,
CVE-2016-2107 and the CBC support probes of Lucky13 and the POODLE
padding-oracle checks are decided on the versions the server speaks, as
testssl.sh decides them; a ServerHello in that version still counts.
Individually selected checks (`--rc4` alone) run no protocol scan and keep
such probes inconclusive.
The POODLE padding-oracle probes (Zombie POODLE, GOLDENDOODLE, Sleeping
POODLE, OpenSSL 0-Length) cover every resolved address the same way as the
other checks: a multi-IP target gets one scan per address (by default, so
`--test-all-ips` changes nothing here; `--first-ip-only` and `--ip` scan one
address), and the per-address verdicts are merged worst-case: a variant is
vulnerable if any address is, and inconclusive when any address is
inconclusive and none is vulnerable.
Every padding-oracle check sends encrypted records the server actually
decrypts. CipherRun runs the TLS 1.0, 1.1 or 1.2 handshake itself (RSA, DHE or
ECDHE over X25519/P-256/P-384; extended master secret when the server agrees,
never encrypt-then-MAC), derives the session keys with the TLS PRF (RFC 5246
§6.3; the MD5/SHA-1 PRF for TLS 1.0/1.1), checks them by decrypting the
server's Finished message, writes one crafted application_data record (with an
explicit IV on TLS 1.1/1.2, continuing the CBC chain of the Finished record on
TLS 1.0) and records the reaction (the alert, decrypted with the server write
key; application data; whether the connection closes; the time to the first
reaction). As neither the handshake nor the record layer goes through
OpenSSL's TLS stack, every CBC suite with RSA, DHE or ECDHE key exchange can be
tested whatever OpenSSL build is linked: AES and 3DES-EDE are encrypted with
OpenSSL, Camellia (128/256, SHA-1/SHA-256/SHA-384), ARIA (128/256,
SHA-256/SHA-384, RFC 6209) and SEED (SHA-1) with built-in implementations
checked against the RFC 3713, RFC 5794 and RFC 4269 test vectors, so a
Camellia-, ARIA- or SEED-only server is tested rather than Inconclusive.
A padding oracle can be limited to one record-layer configuration (one
cipher's hardware offload, the TLS 1.0 implicit-IV path), so the checks test
each CBC family the server accepts: a protocol version, a block cipher and a
MAC (SHA-1, SHA-256, SHA-384). Discovery offers every testable suite per
protocol and excludes the family of the server's pick until it refuses (one
ClientHello per accepted family, plus one per protocol); up to 6 families are
tested, the server's first pick on each protocol first, then one family per
other (protocol, cipher) pair, then MAC variants. The details lead with the
deciding family's evidence, list every family's verdict and name the accepted
families left untested. A probe connection that fails (a lost packet, a slow
handshake) is retried once, as is a failed discovery probe; a second failure
makes that family inconclusive. An incomplete discovery leaves an accepted
family untested, so a verdict that is not vulnerable is inconclusive then
(and so is TLS POODLE), with the failure in the details. A discovery hello a
connection limiter resets is sent again after the backend pacer's pause.
Zombie POODLE and
GOLDENDOODLE use the record vectors of Tripwire's padcheck (Black Hat Asia
2019) and RUB-NDS TLS-Padding-Oracles: an HTTP request (a NOOP over STARTTLS)
with a valid MAC under POODLE-style padding (right length byte, wrong padding
bytes), the same record with a wrong MAC, and a record with valid padding and
a wrong MAC (one cipher block of padding: 16 bytes, 8 for 3DES). Zombie POODLE
compares the first two (the server leaks MAC validity despite invalid
padding), GOLDENDOODLE the last two (it leaks padding validity despite an
invalid MAC). The same difference in 3/3 rounds, on fresh connections, in any
family is Vulnerable; identical reactions in every round of every tested
family are Not vulnerable; mixed reactions, failed connections and no testable
CBC family are Inconclusive.
Sleeping POODLE times the valid-padding and invalid-padding records the same
way over the first tested family and, as a remote timing signal, is at most a
suspected (inconclusive) finding. It is Not vulnerable only when the whole 95%
confidence interval of the timing difference lies below the 15 ms threshold
(so a loopback server answering in about 1 ms with sub-millisecond jitter is
not vulnerable on every run); an interval that still reaches the threshold is
Inconclusive, never read as the oracle's absence. Failures are logged under
`vulnerability.poodle.crafted_record.*`, discovery under
`vulnerability.poodle.cbc_families.*`, and per-family verdicts under
`vulnerability.poodle.response_oracle.verdict` and
`vulnerability.poodle.openssl_0length.verdict` (with a `family` field).
OpenSSL 0-Length is CVE-2019-1559 (the zero-length record padding oracle in
OpenSSL 1.0.2 before 1.0.2r, as SSL Labs names it), not the SSL 3.0-only
CVE-2011-4576. It sends an encrypted record holding only a wrong MAC plus
padding, once with valid and once with invalid padding, over every tested
family (the oracle only shows on suites without a stitched AES-NI
implementation: SHA-384 MACs, 3DES, Camellia). An affected server (OpenSSL
1.0.2 before 1.0.2r in an application that calls `SSL_shutdown()` twice after
an error) keeps the connection open after the valid-padding record and closes
it after the invalid one; that pattern in all 3 rounds of a family is
Vulnerable, the same reaction in all rounds of every family is Not vulnerable,
and mixed reactions, failed connections or no testable CBC family are
Inconclusive (no CBC suite: not vulnerable). Probe cost: Zombie POODLE,
GOLDENDOODLE and 0-Length open 6 connections per tested family each (at most
36), Sleeping POODLE 60, discovery at most one per accepted family plus 3; each
probe waits up to 3 s for the server to react, so a server that never closes
takes longer.
CVE-2016-2107 (the OpenSSL AES-NI padding oracle of OpenSSL 1.0.1d to
1.0.1s and 1.0.2 before 1.0.2h, introduced by the Lucky 13 fix of 1.0.1d)
follows Filippo Valsorda's tester: over the
same CBC handshake and record layer, it sends one encrypted record of two
blocks whose every byte is the padding length (valid padding, no room for a
MAC), for each AES-CBC family with stitched AES-NI code the server accepts
(SHA-1 over TLS 1.0-1.2, SHA-256 over TLS 1.2). A vulnerable server's length
check underflows and it answers `record_overflow`; a patched one, or one
without AES-NI, answers `bad_record_mac` (`decryption_failed` on some OpenSSL
1.0.x suites). `record_overflow` repeated on a second connection is
Vulnerable, a rejection on every tested family is Not vulnerable, and any
other answer, a failed connection or no testable family (AES-CBC with SHA-384
only) is Inconclusive. Checked against OpenSSL 1.0.2g with AES-NI
(record_overflow on every SHA-1 family), the same build with AES-NI masked
off (`OPENSSL_ia32cap`), 1.0.2q and OpenSSL 3.5 (rejected). Failed probes are
logged under `vulnerability.padding_oracle_2016.probe_failed`.
Padding Oracle 2016 checks report an inconclusive finding when the closed target
cannot accept TCP connections.
The TLS 1.2 protocol probe is also exercised against a local server with
OpenSSL bug-compatible options enabled.
The TLS 1.3 protocol probe is exercised against a local TLS server, reports a
successful negotiation as supported, and keeps a silent post-ClientHello peer
inconclusive when its read deadline expires.
BREACH response reads preserve partial data on recoverable EOF/timeouts and
distinguish fatal read errors; deterministic unit tests cover each outcome.
The BREACH compression probe offers `gzip, deflate, br, zstd` (what current
browsers send), so a server that compresses only with Brotli or Zstandard is
seen as compressing.
BREACH probes and the request that fetches the 0-RTT session ticket send the
header check's browser User-Agent (Chrome on Windows) unless `--user-agent`
replaces it for BREACH: bot-management CDNs such as Akamai answer a bare
`Mozilla/5.0`, or no User-Agent, with a 403 page or stall the response for
tens of seconds, which left both checks inconclusive on www.microsoft.com.
The BREACH reflection and secret probes ask for an uncompressed body
(`Accept-Encoding: identity`, compression has its own probe), so a compressing
server that reflects input is still seen; a body compressed anyway leaves that
axis inconclusive instead of negative.
On a STARTTLS service (`-t smtp`, `-t imap`, ...) BREACH is reported
inconclusive "not tested": the port carries no HTTP over TLS.
Loopback handshake rejection also verifies that all three BREACH axes return an
inconclusive result when TLS cannot be established. Blocking-task join failures
retain the BREACH diagnostic context in the returned error.
GREASE merge tests cover rejection precedence and preservation of the first
inconclusive outcome; response parsing validates alert lengths before reading
fields, and the baseline probe reports only success or an actionable error.
ROBOT probe tests also verify that a peer closing before its certificate is
recorded as a missing sample rather than a failed scan.
Anycast diagnosis records DNS resolution timing/failure and per-address scan
outcomes by index, without logging hostnames or IP addresses.
JARM emits one `DEBUG` completion summary with probe count, inconclusive
(no ServerHello) count, failed-probe count, duration and outcome, and a `DEBUG`
`fingerprint.jarm.probe_failed` event (stage and error category) per probe that
failed in transport; they omit the target and raw handshake data. As in the
reference jarm.py, a probe the server refuses with an alert or by closing or
resetting the connection is a complete answer (zeros in the hash: a TLS
1.3-only server refuses 8 of the 10 probes); only probes that could not
connect, send, or got no answer before the timeout are counted in
`failed_probes` and make the fingerprint partial. A reset probe is sent again
while the backend pacer finds a per-client connection limiter (described
below), so a limiter's reset never enters the hash; one a throttling
backend still resets after its runs counts in `failed_probes`.
The explicit `--probe-status` option emits one connectivity event with duration,
outcome and error category, without the target address.
Without `--probe-status`, `--pre-handshake` or `--ocsp` no preflight runs and
the JSON `probe_status` reads `NotAttempted`, for multi-IP scans as well.
Optional pre-handshake capture failures emit a `DEBUG`
`scan.preflight.capture.failed` event with operation, duration, error category,
and outcome, without the target name or address.
MX lookup failures emit a terminal `dns.mx.lookup.failed` event with duration
and a stable error code; resolver output and domain names stay out of that event.
Successful custom-resolver lookups emit structured started/completed events with
the outcome and record count.
Empty MX answers emit a terminal failure event with a stable error code.
MX server scan summaries emit the same `dns.mx.scan.completed` event for full
success and partial failure, with counts and duration but no hostnames.
Mail transport security checks emit `mail_security.mta_sts.assessed` and
`mail_security.dane.assessed` (INFO, `status` code and counts),
`mail_security.mta_sts.fetch_failed` (WARN, stable `error_code`) and
`mail_security.assessment.completed` (MX host count, duration); none of them
carry the domain, the policy body or TLS-RPT addresses.
`mx.mail_security.skipped` (WARN) is emitted when the resolver cannot be built.
Serial and parallel fan-out tests use a loopback DNS responder to preserve a
host-level resolution error and verify partial-failure summaries without external DNS.
MX aggregation tests also cover duplicate vulnerability merging, preservation of existing
incomplete-coverage context, certificate-derived ratings, and a valid loopback scan request.
CT stream shutdown events include elapsed time and a terminal outcome, both for
the overall stream and each source. Signal, output, and stats tasks inherit the
current command span; each source task has its own `ct_log.source` span. Dropping
the stream future aborts its owned tasks, and source-health validation happens
before any background task starts.
Completed CLI commands and standalone worker runs emit one terminal event with
operation, duration, outcome and exit/error type; they do not log scan targets
or raw error text.
Successful scan completion webhook events include the attempt count, duration
and outcome; terminal failures include duration and a stable error code without
exposing webhook URLs or response details.
The `--local` OpenSSL inventory emits one terminal outcome for the combined
version and cipher-list operation, while its result stays on stdout.
If an OpenSSL subprocess remains active after a timeout but the operating
system refuses the termination request, a separate sanitized warning records
that process-control failure.
The API TLS listener reports accept failures with a retry delay and outcome; its
backoff grows from 100 ms to a 5 s cap to limit CPU and warning volume during
persistent listener errors.

API middleware creates a `http.request` span with the generated `request_id`,
HTTP method, and matched route template around downstream request handling.
The span is carried through scan WebSocket upgrades and their send/receive tasks,
and queued scan jobs retain their `scan.job` span through the spawned scan task,
so asynchronous diagnostics retain their operation context. The response's
`X-Request-ID` can be used to find that request's structured audit event and
related spans. Unmatched paths use a fixed marker; query strings, request bodies and
authorization headers are not written to logs, and the client IP appears only
in the `audit` target's `api.request.completed` event, never in diagnostic
spans. Do not add credentials,
webhook URLs, certificate contents, or alert message bodies to tracing fields.
Production blocking probes and email alert sends use the same current-span
propagation helper, so their diagnostics remain attached to the active scan or
monitor operation. The standalone worker's executor and monitor's per-domain
scans and signal handlers also retain the invoking command span.

With the `otel` feature enabled and an OTLP endpoint or exporter configured,
tracing spans are exported through OTLP over HTTP. Transient HTTP failures are
retried up to three times with exponential backoff and jitter; after the initial
attempt and retries are exhausted, the batch is lost. A collector outage is
reported once as a `telemetry.export.failed` WARN with a stable `error_code`
(later failed batches of the same outage log at DEBUG), and
`telemetry.export.recovered` is logged at INFO when export works again; neither
includes the collector's response body.
`OTEL_EXPORTER_OTLP_TIMEOUT` (or `OTEL_EXPORTER_OTLP_TRACES_TIMEOUT`) limits
each HTTP request attempt. This uses the Rust OTLP SDK's opt-in
`experimental-http-retry` feature. Without `otel`, logs and spans remain local
and no telemetry service is required.

Native HTTPS is available by setting `tls_cert_file` and `tls_key_file` to a
certificate chain and private-key PEM file. The two paths must be configured
together; otherwise the API remains HTTP for local development. TLS handshakes
are completed before Axum receives a connection; up to 1024 run concurrently,
and a client that has not finished its handshake within 10 seconds is
disconnected, so a client that connects and stays silent does not delay
others.

Set `tls_client_ca_file` to a PEM CA bundle to require client certificates for
every HTTPS connection (mTLS). Keep the CA file owner-readable and distribute
client certificates separately from API credentials.

`Dockerfile.lab` and `compose.lab.yml` are an explicit packet-capture laboratory with pinned sslscan/testssl.sh sources and digest-pinned SSLyze/TLS-Scanner services. It grants `NET_ADMIN` and `NET_RAW`; use it only on systems and targets you are authorized to test.

```bash
mkdir -p captures results
docker compose -f compose.lab.yml run --rm cipherrun-lab
make lab-validate
```

`make lab-validate` starts isolated weak and modern TLS fixtures, records CipherRun,
sslscan, SSLyze, testssl.sh, TLS-Scanner, and OpenSSL results, and fails when the expected TLS 1.2/1.3
negotiation boundary changes. See the public [validation coverage matrix](docs/validation-coverage.md).
Every CLI flag and subcommand option has a recorded invocation, target, observed result and
verdict in the [CLI option verification matrix](docs/option-verification.md), including the
flags that could not be verified on the test host and why.

---

## Quick Start

```bash
# Scan a host
cipherrun example.com

# Scan a URL
cipherrun https://example.com

# Run full vulnerability scan
cipherrun -U example.com
```

---

## Usage

Modes that are not a TLS scan act on a few global flags only, and any other
flag given with them is rejected with an error naming it (and listing what the
mode accepts) instead of being silently ignored. Every mode takes `-v`,
`--logfile`, `--color`/`--no-color` and `--version`. On top of that:
`pqc --ssh-host` takes `-4`, `-6`, `--resolvers`, `--allow-private`,
`--allow-cidr`, `--proxy`, `--connect-timeout` and `--socket-timeout`, while
`pqc --ssh/--vpn/--code`, `diff`, `schema` and `remediate` take nothing else;
`--serve` takes the `--api-*` flags and `--db-config`; `--worker` takes
`--api-config` and `--db-config`; `--ct-logs` takes the `--ct-*` flags;
`--compare`/`--changes`/`--trends`/`--dashboard` take `--db-config`, `--json`,
`--json-pretty`, `-o`, `--outprefix`, `--overwrite` and `-q`; `--db-init`,
`--cleanup-days` and `--history` take `--db-config` and `--history-limit`; the
monitor flags are described under certificate monitoring. The listing and
example-file flags (`--show-ciphers`, `--list-compliance`, `--local`, which
also takes `--openssl`, `--api-config-example` and `--db-config-example`) exit
without scanning, so a target or scan flag next to them is an error too.
Neither example writer replaces an existing file, and both create theirs
owner-only (`0600`), since that is where credentials go.
Likewise a flag that
only acts with another one is an error without it: `--history-limit` needs
`--history`; `--db-config` needs `--store`, a database action, an analytics
query, `--serve` or `--worker`; `--api-host`/`--api-port`/`--api-max-concurrent`/
`--api-swagger` need `--serve` (`--api-config` also takes `--worker`);
`--monitor-domain(s)` need `--monitor` (`--monitor-config` also takes
`--test-alert`); `--ct-poll-interval`/`--ct-batch-size` need `--ct-logs`;
`--compliance-format`/`--severity` need `--compliance`; and
`--policy-format`/`--enforce` need `--policy`. `--max-retries`,
`--retry-backoff` and `--max-backoff` are rejected next to `--no-retry`,
which switches retries off. `--mx`, `--file`/`--asn`/`--cidr` and
`--scan-all-ips` print a summary per target, so the full-result display flags
(`--wide`, `--hints`, `--show-times`, `--iana-names`, `--show-cipher-ids`,
`--colorblind`, `--show-certificates`, `--warnings`), the `--dns` and
`--response-only` views and `--export-hello` are rejected there; they apply to
a single-target scan (`--dns` prints the certificate's names, so it runs the
certificate phase even beside `-p`). The certificate filters
(`-x`/`--expired`, `--self-signed`, `-m`/`--mismatched`, `-r`/`--revoked`,
`-u`/`--untrusted`) select mass-scan results (`--file`/`--asn`/`--cidr`), so
a single target, `--mx` or `--scan-all-ips` rejects them. `--random-sni` and
`--reverse-ptr-sni` generate an SNI only for a target given as an IP address:
they are rejected with a hostname target, with `--mx` and next to `--sni-name`
(with `--file` they apply to the file's IP-address lines). `--reverse-ptr-sni`
uses the PTR name only when it resolves back to the address; otherwise the
warning `scanner.sni.reverse_ptr_unavailable` gives the reason (no PTR record,
a mismatching forward lookup, or no usable DNS resolver). `--append` needs
`--csv`, `--outprefix` needs a report file (`--json`, `--json-multi-ip`,
`--csv`, `--html`, `--xml`, `--sarif`, `--junit` or `-o`), and `--overwrite`
needs one of those or `--export-hello`. `--client-hello` and `--server-hello`
put the raw hellos only into the JSON report, so they need `--json`,
`--json-multi-ip` or `-o`; they capture the hello even when the scan runs no
fingerprint (e.g. `-p`), as `--export-hello` does. `--user-agent`, `--basicauth` and
`--reqheader` shape the HTTP requests of the header check and BREACH, so a
scan that sends none (e.g. `-p` alone) rejects them; `--sneaky` only changes
the header check's User-Agent, so it needs that check and is rejected beside
`--user-agent`. The header check (`--headers`, also run by `--hsts-preload`
and `--assume-http`) sends an HTTPS request straight to the scanned port, so
those flags are rejected with a STARTTLS mode (`-t`, `--starttls-*`), RDP
(`--rdp` or port 3389) and `--mx`, whose services never answer it; for the
same reason `--mx` rejects the HTTP request flags unless a vulnerability check
(BREACH) is selected.

### Common Commands

```bash
# Protocol testing
cipherrun -p example.com

# Explicit QUIC/UDP and HTTP/3 probe
cipherrun --quic example.com:443

# Encrypted ClientHello verdict from the target's HTTPS/SVCB record
cipherrun --ech example.com:443

# Cipher enumeration
cipherrun -e example.com

# JSON output
cipherrun --json results.json example.com

# HTML report
cipherrun --html report.html example.com

# CI artifacts
cipherrun --sarif results.sarif --junit results.junit.xml example.com
# Report files are never overwritten without --overwrite (--append adds to a
# CSV); an existing one stops the run before any probe is sent, and so do two
# reports naming the same file, a report path that is a directory, or one whose
# directory does not exist. Write errors name the file.
cipherrun --overwrite --json results.json example.com

# Mutual TLS: --mtls takes one PEM with certificate and key, --certs/--pk two
# files; --pkpass decrypts an encrypted key. A key that does not match the
# certificate is refused before any probe is sent.
cipherrun --certs client.crt --pk client.key example.com

# CI failure thresholds
cipherrun --fail-on high example.com
cipherrun --policy policy.yaml --fail-on-policy example.com

# Compare versioned scan results (exit 4 on drift); --mx JSON results too
cipherrun diff baseline.json current.json
cipherrun diff mx-baseline.json mx-current.json
cipherrun --mx example.com --baseline mx-baseline.json
cipherrun --baseline baseline.json example.com

# Generate reviewable hardening snippets from a scan result
cipherrun remediate results.json --format nginx
cipherrun remediate results.json --format envoy --output envoy-tls.yaml

# Explicitly authorized internal-network scans (local CLI only). Without these
# flags every address the IANA IPv4/IPv6 Special-Purpose Address Registries mark
# "Globally Reachable: False" is refused (RFC 1918, loopback, link-local,
# 100.64.0.0/10, 192.0.0.0/24 except the .9/.10 anycast addresses,
# 198.18.0.0/15, 240.0.0.0/4, fc00::/7, 2001::/23 except its globally reachable
# entries, 3fff::/20, 5f00::/16, ...), plus NAT64/6to4/mapped IPv6 forms of them
cipherrun --allow-private intranet.example.internal
cipherrun --allow-cidr 10.20.0.0/16 host.internal
# The monitor takes the same opt-ins, for addresses and local names alike
cipherrun --monitor --monitor-domain intranet.example.internal --allow-private
# A --monitor-domains file holds "host[:port] [interval]" lines (# comments);
# an invalid line stops the monitor with the file name and line number
# (and so does an inventory with no domain at all: exit 1)
cipherrun --monitor --monitor-domains domains.txt
# The private-address check covers only the family that will be connected to:
# with -4 a private AAAA record (e.g. ::1) does not refuse the scan, while any
# private A record still does (and -6 likewise for AAAA). Same for pqc --ssh-host.
cipherrun -4 dual-stack.example.com

# Live SSH post-quantum key-exchange check (reads the server KEXINIT, no login)
cipherrun pqc --ssh-host github.com
cipherrun pqc --ssh-host git.example.com --ssh-port 2222 --json

# Servers that accept few simultaneous connections (embedded devices, BMCs,
# single-threaded servers, rate-limited MX): -U and --full run at most 5
# vulnerability tests against the target at once (sslyze's per-server default);
# lower it, down to 1 (one test at a time, as testssl.sh runs them).
# --max-concurrent-ciphers bounds the suite enumeration of both the cipher
# phase and the vulnerability checks (which reuse the cipher phase's list when
# it ran, see below). --max-concurrent-vuln-tests needs a scan
# that runs vulnerability tests (-U, --full, --fail-on or a single check);
# otherwise it is refused instead of being ignored
cipherrun -U --max-concurrent-vuln-tests 1 --max-concurrent-ciphers 1 192.0.2.10

# Of the vulnerability checks only BEAST reads a suite enumeration, and only
# of TLS 1.0 and SSL 3.0 (RC4, NULL, EXPORT, 3DES and the other weak-suite
# checks send their own targeted probes), so a broad scan enumerates just
# those two versions, and none on a server without them. When the scan's
# cipher phase already enumerated every suite of the same target (--full, or
# -U with -e, -E, -s, -F, -S or -P), BEAST reuses its lists and enumerates
# again only a version with failed probes; a protocol phase that probed every
# version (no --tls12-style filter) likewise replaces the checks' own protocol
# scan. Against local OpenSSL 4 servers -U opened 624 -> 256 connections
# (TLS 1.2+) and 1094 -> 537 (TLS 1.0+), and -U -p 1120 -> 537, with the
# same verdicts
cipherrun --full 192.0.2.10

# Scan intensity presets
cipherrun --profile safe example.com
cipherrun --profile standard example.com
cipherrun --profile aggressive example.com
```

`--no-ciphersuites` and `--profile safe` turn cipher suite enumeration off, so
the cipher suite flags (`-e`, `-E`, `-s`, `-F`, `-S`, `-P`) are refused with
them instead of being dropped.
A fingerprint database (`--ja3-db`, `--ja3s-db`, `--jarm-db`) is refused when
the scan does not compute that fingerprint (`--ja3=false`, or a focused scan
such as `-p` without `--ja3=true`), instead of being loaded and ignored.

Internationalized domain names can be given in Unicode (`cipherrun bücher.de`,
`cipherrun https://例え.jp`, `--mx münchen.de`, `--sni-name`, `--xmpphost`,
`-f` target files, API `target` values). CipherRun converts them once, at
input, to their ASCII (punycode) form with strict UTS-46 / IDNA2008 rules
(`bücher.de` becomes `xn--bcher-kva.de`), and uses that form for DNS, SNI,
certificate name matching, the SSRF checks and every report. A name that
IDNA rejects (a disallowed code point, a Bidi or joiner-rule violation, an
over-long label) is refused with `... is not a valid internationalized domain
name`. These rules do not flag look-alike (homograph) names made of valid
characters, so check the punycode form in the output when that matters.

Before scanning, CipherRun makes one TCP connect to each resolved address,
bounded by `--connect-timeout` (or `--socket-timeout`, default 10 s). If no
address accepts a connection the scan is not started: the CLI prints, for
example, `Error: cannot connect to 192.0.2.1:443 (connection timed out)` and
exits non-zero instead of reporting results made only of timeouts. With
`--probe-status` the failed probe is reported in the result instead. In mass
and `--mx` scans the unreachable host is recorded as that target's failure and
the batch continues (a mass scan scans a repeated target, from a targets file
or overlapping ASN prefixes, once); in multi-IP scans an address that refuses connections is
listed as a failed address, and the report warns `<address>: scan failed (...);
results cover the other addresses only`, since the merged result and grade
leave it out. With `--first-ip-only` the scan uses only the
first resolved address, so that address itself must accept the connection:
when it does not, the scan is not started even if a later address answers
(for example `Error: cannot connect to 203.0.113.10:443 (connection timed out;
--first-ip-only scans only the first resolved address of example.com, other
addresses accept connections: 203.0.113.11; pin one with --ip or drop
--first-ip-only)`), rather than running every phase against the dead address.
On the connection it opened, the same check sends one TLS 1.2 ClientHello
(after the STARTTLS negotiation with `--starttls`/`-t`, or the RDP negotiation)
and waits up to `--socket-timeout` (default 10 s) for any reply: a
ServerHello, an alert, or even a close or reset shows a live service. An
address that accepts TCP but stays silent (not a TLS service, a service that
waits for the client to speak another protocol, or a hung listener) counts as
unreachable, like testssl.sh's and sslyze's connectivity checks: `Error: cannot
connect to 127.0.0.1:8080 (connection accepted, but no reply to a TLS
ClientHello; not a TLS/SSL service?)`, or `no reply to the STARTTLS
negotiation` for a STARTTLS server silent before its greeting, exit 1 within
about one timeout instead of minutes of timed-out phases reported as "not
supported" with a grade. The API answers it `504 TARGET_TIMEOUT`. An address
whose reply is not a TLS or SSLv2 record (a plain HTTP, SMTP or SSH service
on the port) is refused at once the same way, quoting the first bytes it
sent: `Error: cannot connect to 127.0.0.1:8080 (connection accepted, but the
reply to a TLS ClientHello is not TLS/SSL ("HTTP/1.0 400 Bad"); not a
TLS/SSL service)`, exit 1 (API `502 TARGET_HANDSHAKE_FAILED`, without the quoted bytes), instead of a report
listing every protocol as "Not supported" and exiting 0. When the scan sent
no STARTTLS and the reply looks like a plaintext greeting of a STARTTLS
protocol (`220` SMTP/FTP/LMTP, `200`/`201` NNTP, `* OK` IMAP, `+OK` POP3, a
ManageSieve capability line, an IRC `NOTICE`/`ERROR`, an XMPP stream, an LDAP
Notice of Disconnection, a MySQL handshake), the error names the `-t`
protocol to use: `...; not a TLS/SSL service; it looks like a plaintext SMTP
greeting, try -t smtp to scan TLS after STARTTLS` (a `220` greeting naming
neither suggests `-t smtp or -t ftp`). The API message stays fixed. In a
multi-IP scan a silent address is a failed address like one that refuses
connections; an address that fails this check is recorded as failed with that
error and not probed again by its own per-address scan (which waited for the
same timeouts a second time). A STARTTLS server that answers but refuses the
upgrade (an SMTP `554` greeting, no STARTTLS capability, a `454` reply, a close
before the greeting) is refused the same way, since every phase negotiates
STARTTLS first: `Error: cannot connect to mx.example.net:25 (192.0.2.25:
connection accepted, but the STARTTLS negotiation failed: ... expected 220,
got 554-...)`, exit 1 (API `502 TARGET_HANDSHAKE_FAILED`, without the reply),
as testssl.sh gives up on "STARTTLS handshake failed", instead of a report of
inconclusive verdicts that exits 0. Before an address is declared
silent, the check retries once on a new connection with an SSLv2 CLIENT-HELLO:
an SSLv2-only server reads the TLS record header as an SSLv2 one announcing
thousands of bytes and never answers the TLS ClientHello, so any SSLv2 reply
lets the scan run (and report SSLv2). A silent address therefore takes about
two `--socket-timeout` periods to be refused.
Behind `--proxy` the check opens its connections through the proxy's tunnel
(as the `--probe-status` connectivity probe does): a silent target behind the
proxy is refused the same way, and an address the proxy cannot reach is
reported as `the proxy could not connect to it (...)` with the proxy's answer
in the parentheses: the HTTP CONNECT status line (`Proxy CONNECT failed:
HTTP/1.1 403 Forbidden`; status code and reason phrase only, control
characters escaped, at most 128 characters), the SOCKS5 reply name (`host
unreachable (reply 4)`), or why the proxy itself could not be reached. A `--quic`
request that sends nothing over TCP (`--quic` alone: one UDP QUIC
version probe per address) skips the check, and no UDP liveness check
replaces it: a silent UDP port is what a host without QUIC looks like
(firewalls drop the datagram, and there is no reset to tell a dead host
apart), so refusing on it would turn the QUIC verdict into an error, and
the probe already ends within one `--socket-timeout`, reporting silence as
inconclusive. `--quic` beside a TLS protocol, `--ech`, `--probe-status` or
any other check that connects over TCP is checked like any other scan. When a host has both IPv4 and IPv6
addresses and one family is entirely unreachable from the scanning host (no
route: every connect timed out or failed), that family is skipped with a
warning naming each skipped address and why it failed (`connection timed
out`, `connection failed: ...`); not behind `--proxy`, where the proxy's routes
decide. A refused connection is an answer from the server's host, so a family
whose addresses refuse is routable and is not skipped: each such address is
a failed address of the multi-IP scan (`localhost` served on IPv4 only lists
`::1  ERROR: cannot connect to localhost:443 (::1: connection refused)` and
warns that the results cover the other addresses only), since clients that
pick that address fail too. A failed address makes the run incomplete, so it
exits `1`, ahead of a compliance, policy, `--fail-on` or drift verdict on the
addresses that answered (the same in `--scan-all-ips`, `--file`/`--asn`/`--cidr`
and `--mx` runs). The mass-scan summary counts such targets as `Incomplete`
and names the addresses on the target's row (`Unscanned: ::1`). As for a
failed MX host, the merged "not vulnerable" verdicts become inconclusive (the
failed address may be vulnerable), while a vulnerability confirmed on a
scanned address stays confirmed.

Behind `--proxy` the TLS probes reach each scanned address with an HTTP
CONNECT to its IP. The HTTP security-header request (`--headers`) does the
same when `--sni-name` or `--ip` is set: it opens the CONNECT tunnel to the scanned
address itself, sends the `--sni-name` value (else the target hostname) as TLS SNI and as `Host`, and reads only the response head (at most 64 KiB, within the
10 s request timeout). It keeps `--user-agent`, `--reqheader`, `--basicauth` and
the `--mtls` client certificate, and offers only HTTP/1.1 over that tunnel.
Redirects to other hosts tunnel to the checked address of that host. Without `--sni-name` or `--ip` the proxy is asked to
CONNECT to the target hostname. The plain-HTTP request of the `redirection`
test follows the same rule (see the `redirection` test above). Without
`--proxy` the header requests connect straight to the checked addresses and
ignore `HTTP_PROXY`/`HTTPS_PROXY`, which would resolve redirect targets again
past the private-address check.

An HTTP proxy's CONNECT reply (status line and headers together) must arrive
within the connect timeout of the connection it opens (`--connect-timeout`
for the TLS probes), and never takes longer than 10 s; the SOCKS5 handshake is
bounded by the same connect timeout.

`--proxy` also accepts a SOCKS5 proxy for TLS scans:
`socks5://[user[:pass]@]host[:port]` or `socks5h://...` (RFC 1928, no
authentication or RFC 1929 username/password, default port 1080,
percent-encode special characters in credentials). Every TCP probe (raw
ClientHello probes, the OpenSSL and rustls handshakes, STARTTLS) goes through
the proxy. With `socks5://` the scanner resolves the target itself (SSRF
rules apply) and asks the proxy for each address by IP. With `socks5h://` the
target is still resolved locally for the SSRF check and the report, but the
proxy is asked for the target hostname and picks the address itself, so
only one address is scanned (no per-address multi-IP scan, and the
reachability check asks the proxy for the name once instead of once per
resolved address; a refusal names the host, not an address) and the reported
IP may not be the one the proxy reached. `--ip` pins the address under
`socks5h://` too: the proxy is then asked for that address, never for the
name (SNI and `Host` stay the hostname), and `scanned_ip` reports it. Because
the proxy picks the address of a hostname target, `socks5h://` refuses `-4`/`-6`
and `--resolvers` (as the SSH probe does) unless `--ip` pins an address of the
requested family or the target is an address; use `socks5://` to resolve
locally. The header request (`--headers`)
always uses the tunnel described above behind a SOCKS5 proxy, with the target
hostname (or `--sni-name`) as SNI and `Host`. `--ssl-native` shells out to
`openssl s_client`, which speaks only HTTP CONNECT: behind a SOCKS5 proxy
that certificate fetch fails with an explicit "skipped under a SOCKS5 proxy"
error instead of bypassing the proxy. Behind an authenticated HTTP proxy it
passes `-proxy_user` and reads the password from the child's environment
(`-proxy_pass env:...`, needs OpenSSL 3.0 or later), so the password never
appears in the process list; the client key password is passed the same
way (`-pass env:...`). UDP probes (`--quic`) never use the
proxy. Proxy credentials are never logged.

### Live SSH key-exchange PQC probe

`cipherrun pqc --ssh-host HOST[:PORT]` opens one TCP connection to each
resolved address of the SSH server (port 22 unless `--ssh-port` or an embedded
port says otherwise; an `--ssh-port` that differs from the embedded port is
rejected rather than silently winning), exchanges identification strings, reads the server's unencrypted
`SSH_MSG_KEXINIT`, then sends `SSH_MSG_DISCONNECT`. It never authenticates and
never completes the key exchange. It reports the banner and software version,
the full kex, host-key, cipher, MAC and compression lists, whether a PQ hybrid
kex (`mlkem768x25519-sha256`, `mlkem768nistp256-sha256`,
`mlkem1024nistp384-sha384`, `sntrup761x25519-sha512[@openssh.com]`) is offered,
the server's first-listed kex, and an HNDL exposure: `high` (no PQ hybrid),
`partial` (PQ hybrid offered but classical kex still negotiable; an
unrecognised kex name counts as classical) or `mitigated` (PQ hybrid only). Exit code 2 means classical kex is still
negotiable (a finding, as are quantum-vulnerable entries from `--ssh`, `--vpn`
and `--code`); exit code 1 is kept for a probe that failed and for `pqc` run with nothing selected (a usage error
explained on stderr). `--json` prints the whole `pqc` report (config, VPN, code and SSH
host sections) as JSON. An `sshd_config` given to `--ssh` without a `KexAlgorithms` line is judged
against sshd's built-in default of OpenSSH 10.0 (`mlkem768x25519-sha256` and
`sntrup761x25519-sha512` ahead of the classical exchanges; OpenSSH 9.0 made
sntrup the default), and the report says so and suggests confirming the
effective list with `sshd -T`.

`pqc --code` flags classical asymmetric key generation and agreement calls
line by line (RSA/EC/DH/DSA in Python `cryptography` and PyCryptodome, Go
`crypto/rsa`, `crypto/ecdsa` and `crypto/ecdh`, Java `KeyPairGenerator` and
`KeyAgreement`, Node.js `generateKeyPair`, `createECDH` and
`createDiffieHellman`, OpenSSL `EC_KEY_new`/`DH_new`) and RC4, DES, MD5 and
SHA-1; it is a pattern match, not a data-flow analysis.

`pqc --vpn` on a WireGuard config counts its `[Peer]` sections: a peer
without a `PresharedKey` is a quantum-vulnerable X25519 key exchange (a
finding), and a `PresharedKey` on every peer is reported PQC-safe with score
100, since WireGuard mixes the symmetric key into its handshake for
post-quantum resistance (wg(8), WireGuard paper §5.2).

Every resolved address (after `-4`/`-6`) is probed, at most 4 at a time, in a
fixed order (IPv4 then IPv6, ascending), each with its own connect and
exchange timeouts. With one address this is a single probe. The summary
fields and the HNDL exposure describe the worst address (`high` beats
`partial` beats `mitigated`; ties keep the first). The `addresses` list in
JSON (and an `Addresses probed` block in the terminal when there is more than
one) gives each address's banner, software, kex list, PQ hybrids, preferred
kex and exposure, or its error. `addresses_differ` is `true` when answering
addresses disagree on SSH version, software version, kex or host-key lists
(banner comments, which often name the node, are ignored), and
`failed_addresses` counts addresses that could not be probed: if any failed,
the run exits 1 (outranking a finding's 2), even when every answering address
is `mitigated`, since the others are unknown. Like the TLS scan, an address family none of whose
addresses can be reached while the other family answers (typically IPv6 from
an IPv4-only host: no route, timeout) is skipped; a refused connection counts
as reached, so an SSH service missing on one family is still a failure. A skipped family's addresses are listed with
`family_unreachable: true`, are not counted in `failed_addresses`, a note
names the family, and a `pqc.ssh_kex_probe.address_family_unreachable`
warning is logged. The probe fails only when no address answers.

`--proxy` can be an HTTP CONNECT proxy (`host:port`, `http://...`) or, for
this probe only, a SOCKS5 proxy (RFC 1928, no authentication or RFC 1929
username/password, `socks5://[user[:pass]@]host[:port]`, default port 1080;
percent-encode special characters in credentials). With `socks5://` names are
resolved locally (through `--resolvers` when given), the SSRF rules and
`-4`/`-6` apply, and every address is probed through the proxy by IP. With
`socks5h://` the proxy resolves the name (curl's convention): the probe sends
the hostname, so only the address the proxy picks is probed (a note says so),
and `-4`/`-6` and `--resolvers` are refused because they cannot be enforced; hostnames such as `localhost` or `*.internal` still
need `--allow-private`, and IP-literal targets are still SSRF-checked, but
which address a remote-resolved name reaches is the proxy's decision.
Proxy credentials are never logged. TLS scans accept the same SOCKS5 proxies
(see the proxy notes above).

When the probe fails it prints a short reason, e.g. `Error: SSH probe of
host:22 failed: connection refused`, `... timed out`, `... the server
closed the connection before the SSH key exchange` (also when it resets the
connection, as a TLS service answering the SSH banner does), `... the server does not
speak SSH 2.0` or `... SOCKS5 proxy: proxy rejected the username/password`;
raw server or proxy replies and credentials are never printed.

Limits: the first-listed server kex is the server's preference; the algorithm
a session actually uses is the client's first mutually supported choice.
Host-key algorithms are always classical today and are reported as an
authentication risk, not an HNDL exposure. The probe follows the scanner's
SSRF rules (`--allow-private`, `--allow-cidr`), `-4`/`-6`, `--resolvers`
(names are looked up through those DNS servers, otherwise the system
resolver), `--connect-timeout`
and `--socket-timeout` (whole banner + KEXINIT exchange, default 15 s), and
`--proxy` (HTTP CONNECT, which must allow CONNECT to the SSH port, or SOCKS5
as above). These flags and the logging/colour flags may go before or
after the subcommand: `cipherrun pqc --ssh-host 10.0.0.5 --allow-private`
and `cipherrun --allow-private pqc --ssh-host 10.0.0.5` are the same.

### Sibling host discovery (PQC)

```bash
# After the scan, find other hosts of the domain and check each for a PQ hybrid group
cipherrun --discover-hosts example.com
cipherrun --discover-hosts --discover-limit 10 --json results.json www.example.com
```

`--discover-hosts` (single-target scans only) collects other DNS names of the
target's registrable domain from Certificate Transparency, the SANs of the
scanned leaf certificate (only when the certificate phase ran) and the
domain's MX hosts. Two CT search services are queried at the same time and
their names merged: the public crt.sh JSON API (a wildcard search, falling
back to an apex search when crt.sh fails) and the unauthenticated SSLMate Cert
Spotter API (`/v1/issuances?...&include_subdomains=true&expand=dns_names`,
at most 3 pages; one HTTP 429 is retried when `Retry-After` asks for 10 s or
less, otherwise the service is reported unavailable). Names are lowercased, wildcard labels stripped,
deduplicated and kept only when they equal or sit under the registrable
domain; MX hosts run by a third party are therefore dropped. Unicode names
are converted to punycode first. The registrable domain (eTLD+1) comes from
the Public Suffix List compiled into the binary (the `psl` crate; the list is
as fresh as the build), so `example.co.uk`, `example.com.au` or
`city.kawasaki.jp` are scoped correctly. Private-section entries count too:
for `docs.alice.github.io` the domain is `alice.github.io` and other
customers of `github.io` or `herokuapp.com` are never included. A TLD missing
from the list falls back to the PSL default rule (last label is the suffix).
Names that do not resolve, or
that only resolve to private/reserved addresses (unless `--allow-private` /
`--allow-cidr`), are skipped; `-4`/`-6` and `--resolvers` apply, and IPv4 is
preferred. At most `--discover-limit` hosts (default 25, max 500) are
checked, at most 4x that many names are resolved, and the report says when
the list was truncated.

Each sibling gets a quick check on port 443, not a full scan: the hybrid
groups X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 are offered
one at a time (first accepted wins), then X25519, P-256 and P-384 to confirm
TLS and name a classical group. Five hosts are checked in parallel with a 15 s
budget each. The terminal table and the JSON `host_discovery` object list
host, IP, PQC hybrid (`yes`/`no`/`unreachable`/`unknown` when the local
OpenSSL cannot offer the hybrid groups, `error` when the name is not a valid
scan target, logged with its cause as `pqc.host_discovery.probe_target_invalid`)
and the accepted group; for `error` the cause is also printed under the row and
given in the host's JSON `error` field (control characters escaped, null
otherwise). Each CT
service's status is shown next to the `ct` source (`ct 40 (ct_crtsh
unavailable, ct_certspotter ok)`), in JSON `host_discovery.ct_providers`
(`provider` `crtsh`/`certspotter`, `outcome` `ok`/`unavailable`, in-scope
`names_found`, `error_code`) and as `CT Services` in the HTML/CSV reports;
`ct` is `unavailable` only when both fail, and the other sources still run.
crt.sh often answers 502 for large domains and Cert Spotter can time out on
them too (504 for cloudflare.com in December 2026); its anonymous quota is
small (about 10 requests per window), and a Cert Spotter page failure after
the first keeps the names already read. Both requests carry only the domain
and a generic User-Agent, use timeouts and cap the response size.

### STARTTLS Examples

```bash
# SMTP with STARTTLS
cipherrun -t smtp mail.example.com:587

# IMAP with STARTTLS
cipherrun -t imap mail.example.com:143

# Telnet with STARTTLS
cipherrun -t telnet legacy.example.com:23

# RDP (X.224 negotiation first; implied when the target port is 3389)
cipherrun --rdp rdp.example.com:3389

# Every MX host of a domain on port 25 (SMTP STARTTLS unless -t selects another mode)
cipherrun --mx example.com

# The same hosts on SMTPS: port 465 uses implicit TLS (RFC 8314), other ports STARTTLS
cipherrun --mx example.com --port 465

# Post-quantum readiness of mail delivery: one row per MX host
cipherrun --mx example.com --pq-readiness --show-groups
```

SMTP and LMTP identify themselves with `EHLO`/`LHLO` and the target name
(`--xmpphost` sets only the XMPP stream `to` domain and is rejected with other
STARTTLS modes). For a target given as an IP address the argument is the RFC 5321
address literal (`[192.0.2.1]`, `[IPv6:2001:db8::1]`): a bare IPv6 address is
rejected by MTAs such as Exim ("501 Syntactically invalid EHLO argument(s)").
With `--cidr`/`--asn` and no `--port`, every expanded address is scanned on the
STARTTLS mode's default port (`-t telnet` 23, `--rdp` 3389, `-t smtp` 25, ...).
A port written in the target and `--port` must agree: `example.com:443 --port
8443` (or such a line in a `-f` file) is rejected with an error naming both
ports instead of silently scanning one of them; `example.com --port 8443`,
`example.com:8443 --port 8443` and `https://example.com --port 8443` (the
scheme's default port is not written) are accepted.

With `--pq-readiness`, `--show-groups` or `--full`, `--mx` adds a "Mail
Transport PQC" table: per MX host (in priority order) whether a hybrid
post-quantum key exchange group (X25519MLKEM768, SecP256r1MLKEM768,
SecP384r1MLKEM1024) is accepted over SMTP STARTTLS, the accepted PQ groups,
whether TLS 1.3 is accepted, and the group the server negotiates with a
sending MTA. The `--json` MX report always carries the same data as
`pqc_summary` (`status`, `hybrid_kex`, `pq_groups`, `negotiated_group`,
`negotiated_pq`, `client_profile`, `tls13`, `tls_versions`, `pqc_level`,
`pqc_score`, and `negotiated_classical_addresses` when an MX host has several
addresses and some negotiate a classical group); unknowns are `null`. An MX
host with several addresses is negotiated per address and reported
conservatively, as for multi-IP scans. The table heading names the scanned
port (`--port`, 25 by default). A host that
refuses or times out the TCP connection is reported `unreachable`, and when no
MX host completes a handshake the table says so; on port 25 it adds that
outbound port 25 is blocked on many ISP and cloud networks: such a run says
nothing about the mail servers. The accepted PQ groups are probed one at a time, so they list
what each server accepts. The `Negotiated` column comes from one extra
STARTTLS handshake per MX that offers OpenSSL 3.5's default groups in order
(the `openssl-3.5-default` profile described under PQC readiness): the group a
Postfix or Exim built against OpenSSL 3.5+ with default groups would get.
Sending MTAs with other TLS libraries, older OpenSSL builds without ML-KEM or
their own group settings offer other groups and can negotiate differently. Mail
transport checks only run with `--mx`; a plain domain scan never connects to
port 25. The aggregated `--mx` result keeps the groups and PQC readiness of
the weakest MX host; the JSON, XML, CSV and HTML exports all render them.
When an MX host cannot be scanned, the aggregate's "not vulnerable" verdicts
become inconclusive (that host may be vulnerable), while a vulnerability
confirmed on a scanned host stays confirmed and still caps the grade. The
domain's grade is the grade of its weakest MX host, each host graded on its
own with the scan's options such as `--no-check-certificate` (a host that could
not be assessed, graded Unverified, is skipped; when no host could be assessed
the domain is Unverified, and `--disable-rating` leaves it ungraded), so one
host that serves an expired certificate is not hidden by the others. The
protocol rows list TLS 1.2/1.3 when every MX host accepts them and a
deprecated protocol (SSL 2.0/3.0, TLS 1.0/1.1) when any MX host accepts it.

Every `--mx` scan also checks mail transport security for the domain, in a
"Mail Transport Security (MTA-STS / DANE)" section and a `mail_security`
object in the `--json` MX report; the `--csv` and `--html` MX reports add a
summary table (MTA-STS, policy, TLS-RPT, MX DNSSEC), the MTA-STS MX coverage
table and a per-MX DANE table, and `--xml` a `<mail_security>` section
(`port` names the scanned port). MTA-STS and DANE for SMTP govern MX delivery
on port 25. With `--port N`, DANE looks up the `_N._tcp.<mx>` TLSA records
(RFC 6698 §3), the ones published for the certificate scanned there, and the
MTA-STS certificate check is skipped with an `mx_certificates_not_checked:
port N` warning, because a submission or SMTPS certificate says nothing about
the port 25 one. Control characters in TXT records and policy values are
written as hex pairs (ESC becomes `\1B`) in every format:

- **MTA-STS** (RFC 8461): the `_mta-sts.<domain>` TXT record (`v=STSv1`, a
  valid `id`; several records = no policy), then
  `https://mta-sts.<domain>/.well-known/mta-sts.txt` fetched with strict
  certificate validation (system roots), no redirects, no proxy, a 64 KiB cap
  and a 15 s timeout. Only an HTTP 200 answer counts (RFC 8461 §3.3): any
  other status, including another 2xx or a redirect, is
  `policy_fetch_failed: http_status_<code>` (`policy_unavailable`). The
  policy host is resolved (A and AAAA; one family failing to resolve is
  tolerated when the other answers) through `--resolvers` (or the system
  resolver) and must not resolve to a private address unless
  `--allow-private` or an `--allow-cidr` range covers it; the request goes only to the addresses that passed that
  check. The policy's `version`, `mode` (`enforce`/`testing`/`none`), `mx`
  patterns and `max_age` are parsed, and every MX host is matched against the
  `mx` patterns (`*.` covers one label). In `enforce` mode an MX host not
  covered by the policy, or whose port 25 certificate did not validate, is an
  error; in `testing` mode, or when the TXT record or the policy is itself
  invalid (RFC 8461 §3.1-3.2: senders then deliver as if no policy were
  published), it is a warning. `status` is `not_published`,
  `valid`, `invalid`, `policy_unavailable` or `dns_error`, with the reasons
  in `errors`/`warnings` as stable codes.
- **TLS-RPT** (RFC 8460): whether `_smtp._tls.<domain>` publishes a
  `v=TLSRPTv1` record and its `rua` destinations; a destination that is not
  a `mailto:` or `https:` URI is reported as `unsupported_rua_uri`.
- **DANE for SMTP** (RFC 7672): per MX host, the `_25._tcp.<mx>` TLSA records
  (`_<port>._tcp.<mx>` with `--port`)
  (usage, selector, matching type, data), whether the RRset validates under
  DNSSEC (through a validating resolver over the same `--resolvers`), the
  DNSSEC status of the MX host's address records, and whether a record
  matches the certificate chain the MX host presented over STARTTLS: DANE-EE
  (3) against the leaf (names and dates ignored, RFC 7672 §3.1.1), DANE-TA
  (2) against a certificate the server sent after the leaf, or, when the
  server omits the anchor and the record carries it whole (`2 0 0`
  certificate or `2 1 0` public key, RFC 7671 §5.2.2), against the anchor that
  must have signed the topmost certificate sent; for DANE-TA the chain from
  the leaf up to that anchor must also verify (each certificate signed by the next, issuers
  CA:TRUE with keyCertSign when keyUsage is present, RFC 7671 §5.2) and the
  leaf must name the MX host or the scanned mail domain (RFC 7672 §3.2.2; SAN dNSName, CN only without SANs, one-label
  `*.` wildcards; RFC 7672 §3.2.2). A record that does not match says why in
  `failure`: `no_match`, `chain_not_verified`, `name_mismatch` or
  `anchor_not_presented` (a `2 x 1`/`2 x 2` digest of an anchor the server
  did not send cannot be checked; a chain that ends in a self-signed root is
  complete, so a digest that matches none of it is `no_match`). Selector
  0/1 (full certificate/SPKI), matching 0/1/2 (exact/SHA-256/SHA-512).
  PKIX-TA/PKIX-EE (0/1) records, unknown usage/selector/matching values and
  digests of the wrong length (SHA-256 not 32 bytes, SHA-512 not 64, empty
  exact data) are listed as unusable for SMTP and ignored (RFC 7672 §3.1); a
  set with no usable record is `no_usable_records`, never `mismatch`. The domain's
  MX RRset is validated too (`mx_dnssec`): DANE only applies when the MX
  lookup is DNSSEC-secure (RFC 7672 §2.2.1). `status` is `not_published`,
  `valid`, `mismatch`, `no_usable_records`, `insecure` (TLSA not signed: DANE
  does not apply), `bogus`, `indeterminate`, `certificate_unavailable`,
  `dns_error`, `anchor_not_presented` (nothing matched and a DANE-TA digest
  names an anchor the server did not send, so the result is unverified, not a
  mismatch), or, when the TLSA verdict assumed DANE applied but the MX
  RRset is not secure, `mx_insecure` (DANE does not apply), `mx_bogus` or
  `mx_indeterminate`. The MX host's address records must be DNSSEC-secure
  too (RFC 7672 §2.2.2): otherwise the status is `address_insecure` (DANE
  not applicable: the TLSA records are listed but not checked, so no
  mismatch is reported), `address_bogus` or `address_indeterminate` (no
  DNSSEC evidence either way). The MX gate comes first and overrides it.
  A resolver that strips DNSSEC (the root zone does not
  validate either) gives `indeterminate`, not `insecure`; try
  `--resolvers 1.1.1.1`.

DANE matching and the MTA-STS certificate check use the certificate chain the
MX scan retrieved, so they need the certificate phase (the default scan,
`--show-certificates` or `--pq-readiness`); with only `-p` or `-e` the DANE
status is `certificate_unavailable` and `certificate_valid` is `null`. Example
evidence (Dec 2026): gmail.com and outlook.com publish MTA-STS `enforce` and
TLS-RPT without DANE; posteo.de publishes MTA-STS and DANE-EE 3 1 1 records
that are DNSSEC-secure through `--resolvers 1.1.1.1` and match each MX
certificate.

Limits: a DANE-TA digest record (`2 x 1`/`2 x 2`) can only be checked when
the server sends the anchor, and the certificate used is the one the scan retrieved from one address of each MX
host. The policy is
fetched once per run and is not cached between runs.

A STARTTLS mode only selects the transport: the default baseline (ciphers,
certificate, rating, client simulation, TLS intolerance probes, ...) still runs
over the upgraded connection. `--starttls-only` resolves the target like a scan (`--ip`,
`--resolvers`, `-4`/`-6`), honours `--xmpphost`, `--connect-timeout` and
`--proxy`, negotiates STARTTLS with the first resolved address and stops before
the TLS handshake, printing (or writing with `--json`, which like every export
refuses to replace an existing file without `--overwrite`) one JSON result. Any
other scan flag (`--html`, `--mx`, `-f`, `-U`, `--sni-name`, `--test-all-ips`,
...) is rejected by name instead of being silently ignored.

A multi-line reply to STARTTLS (SMTP/LMTP `220-...` up to `220 ...`, FTP
`234-...`, RFC 5321 section 4.2.1 and RFC 959 section 4.2) is read to its final
line. The TLS server never speaks first, so a server that sends anything after
its STARTTLS acceptance and before the handshake fails the negotiation with
"server sent N unexpected byte(s) after the STARTTLS reply" (SMTP, LMTP, IMAP,
POP3, NNTP, Sieve, FTP and IRC) instead of having those bytes dropped or read as
TLS.
A refused greeting or capability reply is quoted the same way (e.g. "SMTP
greeting failed: expected 220, got 554 5.7.1 ... blocked using
zen.spamhaus.org"), so blocklisting and rate limits are visible.
Reply text that is not UTF-8, such as a Latin-1 banner, is decoded lossily (as
OpenSSL's `s_client -starttls` ignores it) instead of failing the negotiation;
XMPP streams must still be UTF-8 (RFC 6120).
An XMPP `<stream:error>` is reported by its condition (RFC 6120 section 4.9),
e.g. "Server sent stream error <host-unknown/>", with a pointer to
`--xmpphost` when the server does not serve the domain sent in the stream
header (the target name by default), instead of "Connection closed".
An LDAP server that refuses StartTLS is quoted with its LDAPResult resultCode,
the RFC 4511 name and its diagnosticMessage (control characters escaped, cut at
200 characters), e.g. "StartTLS refused with resultCode 52 (unavailable): ...".
A server that answers with an unsolicited Notice of Disconnection (messageID 0,
RFC 4511 section 4.4.1) is reported as "server sent a Notice of Disconnection
with resultCode ...", with the same quoting.

Mail servers often limit TLS handshakes per client (Postfix
`smtpd_client_new_tls_session_rate_limit` answers STARTTLS with `454 4.7.0
Error: too many new TLS sessions`), and a full baseline needs several hundred.
A cipher probe refused that way is not counted as an unsupported suite: the
protocol's cipher list reports `failed_probes` (JSON
`ciphers.<protocol>.failed_probes`) and the scan prints the warning "cipher list
may be incomplete"; its rating warnings say "TLS 1.2 cipher list incomplete (N
probes failed) - grade based on incomplete data", which withholds A+ but keeps
the letter grade the observed suites support. It is a limit of the scan, not of the server's TLS
configuration: rerun later, one MX at a time, or with `--sleep`. The certificate
is fetched right after protocol detection, before the cipher probes, so such a
server still gets its chain, grade and DANE check; later phases (client
simulation, intolerance probes) can still fail with the 454 reply. When every
probe of a protocol fails, its `ciphers.<protocol>` entry is kept with an empty
`supported_ciphers` and its `failed_probes`: the terminal prints "Not
enumerated" for it (never "No ciphers supported"), CSV/HTML cipher tables leave
it out, and the JSON/CSV rating warnings name it ("TLS 1.2 cipher suites not
enumerated (N probes failed) - grade based on incomplete data"), which also
withholds A+.

Schannel (Exchange Online, IIS, `*.mail.protection.outlook.com`) refuses a
suite it does not share by closing the connection (FIN, no alert, no data)
right after the ClientHello. sslscan and testssl.sh read any hello
without a ServerHello as "not offered", and so does CipherRun once the server
has proved it is still answering: a clean close counts as a refused suite only
when the server accepted a suite of the same protocol in that enumeration and
completes a handshake with it again when the enumeration ends. Otherwise (no
suite accepted, or the known-good suite now closes too, as a rate limiter does)
the closes stay `failed_probes`. Timeouts and connect failures are always
failed probes.

Some servers sit behind a per-client connection limiter that resets every
connection past a rate (wiz.world resets each connection after about 30 in ten
seconds, including hellos for suites it accepts). When probes are reset,
CipherRun waits 10 s and probes one reset suite again: if it now gets an answer
the resets were throttling, so the reset suites are retried and the remaining
probes are paced (250 ms between probe starts, doubling each time the limiter
trips again, up to 2 s; the pace carries over to the next protocol), which makes
such an enumeration take a few minutes instead of seconds. If the suite is reset
again, the server resets that hello itself and resets stay `failed_probes` with
no further waits. A `cipher_test.rate_limited` WARN log event records the pace.

The other phases detect the limiter themselves, so a scan without a cipher
phase (`-p`, `-U`, single vulnerability flags) or a phase that runs before it
is not misled either: when a probe of the protocol phase (SSLv2 to TLS 1.3)
or of the shared vulnerability probes (the raw cipher probe behind FREAK,
SWEET32, Lucky13, Logjam export, RC4/NULL and Winshock; DROWN's SSLv2 probe,
Heartbleed's hello, Logjam's legacy DHE flight) is reset, every connection to
the backend pauses for the same 10 s and the probe runs again, the waiting
probes resuming 250 ms apart. An answer shows throttling (`backend.rate_limited`
WARN): every later connection of the scan is paced, each new burst of resets
pauses again and slows the pace (`backend.connections_reset` WARN), and a probe
is run up to three times before its reset counts as the server's answer. A
probe reset again after the cooldown shows the server resets that hello
itself: resets keep their meaning ("not offered" for a protocol hello, which is
how many stacks refuse a version) and cost no further waits. This holds whichever
probe of the burst finishes first: when one probe run after the cooldown is
answered and another of the same burst is reset again, either the server resets
that hello itself or its limiter is slower than the 250 ms pace (one connection
a second), so every connection pauses for another 10 s and the probes run again
at the slowest pace, 2 s apart (`backend.rate_limited.contested` WARN). A probe
reset again there withdraws the throttling verdict
(`backend.rate_limited.withdrawn` INFO) and the pace is lifted; otherwise the
scan stays paced and reports the throttling. A connection
refused after the backend accepted connections of the scan is treated the same
way, since some limiters refuse new connections instead of resetting them.
Client simulations are run again the same way. A simulated handshake that a
throttling backend still resets after its runs, that gets no answer before
`--socket-timeout`, or whose connection cannot be opened is inconclusive, not
a client that cannot connect. The STARTTLS injection probe (CVE-2011-0411) is
also run again after a reset, and a reset that still cuts its conversation
short is inconclusive, never "not vulnerable" read from a partial reply. A
`421` greeting, a `454` to its STARTTLS, or a greeting or reply that does not
come in time before the STARTTLS go-ahead, from a server that took sessions of
the scan is throttling, as in every other STARTTLS exchange: the probe runs
again after the shared pause, and a server that then blocks the client leaves
it inconclusive (a server that never took a session refuses STARTTLS, so
nothing can be injected; one that did not answer in time leaves the probe
inconclusive).

Probes whose verdict rests on a reset run their reset hellos again the same
way: the post-quantum ClientHello tolerance probes
(`pqc_readiness.client_hello_tolerance`), the TLS intolerance variants
(extension, version and long-handshake intolerance) and the first handshake
of the session-resumption probes, whose wait for TLS 1.3 tickets a reset used
to end as "no tickets" (a reset before any ticket now leaves tickets unknown),
the per-key-type certificate handshakes behind `additional_certificate_chains`,
and the renegotiation probes (the RFC 5746 hello and the client-initiated
renegotiation attempt, whose reset reads as a refusal only when it repeats
after the cooldown).
On a backend that throttles this client, a probe still reset after its three
runs cannot be told from the limiter, so it gives no verdict (a protocol or
DROWN's SSLv2 hello is `inconclusive`, not "not offered"): the tolerance
check is `inconclusive` rather than `intolerant`, and an intolerance check is
listed in `inconclusive_checks` rather than detected. A key-type handshake
that stays reset or unanswered is a scan warning ("ECDSA certificate probe
failed ...: a certificate chain the server serves to ECDSA clients may be
missing") rather than a key type the server lacks.

A STARTTLS server can also turn a probe's session away before the ClientHello:
a `421` past a per-client session limit (Postfix
`smtpd_client_connection_count_limit`, Exim `smtp_accept_max_per_host`), a
`454` TLS session rate limit, or a greeting that does not come within
`--socket-timeout`. Such a refusal says nothing about the suite, so after a
10 s cooldown one refused suite is probed again. If the server takes that
session, the refused suites are retried with the same pacing and fewer probes
at once, and the concurrency does not grow back past the level the server
refused for the rest of the scan (`cipher_test.sessions_throttled` WARN). A
session still turned away is tried once more 60 s later (Postfix counts its
per-client rate limits over `anvil_rate_time_unit`, 60 s by default). If that
one is turned away too, the client is blocked (fastmail's MX hosts answer
`421 Client host blocked using internal list; Too many timeouts` after a 21 s
pause and keep the block for hours), so the enumeration stops: the remaining
suites stay `failed_probes` (`cipher_test.sessions_refused` WARN), and each
following protocol costs at most one probe while the block lasts, instead of
minutes of probes waiting out their timeouts and extending the block. The protocol
probes run at once too; a STARTTLS protocol probe left inconclusive (its
session refused by such a limit) is probed again on its own before the
protocol is reported inconclusive.

The pace and the block belong to the backend, not to the cipher enumeration:
every connection the scan opens to the target, in every phase (certificate,
protocol and feature probes, groups, signatures, ALPN, resumption,
renegotiation, client simulation, vulnerability tests, fingerprints), starts at
the shared pace. Once the server has taken a STARTTLS session of the scan, a
session it turns away before the ClientHello in any of those phases is opened
again after the same 10 s cooldown, and after the 60 s rate window if it is
turned away again (`backend.sessions_refused` WARN), so a refusal never becomes
a verdict about TLS. Sessions turned away while such a pause is in force
connected before it and count with the refusal that started it, and
connections already waiting for their paced start slot when a pause starts
wait for it too, so one burst of refusals never escalates the pause twice. If the server still turns it away, the client is blocked
(`backend.sessions_blocked` WARN): no further connection reaches the server
while the block cools down, the remaining probes fail with "the server blocks
sessions from this client" and are reported inconclusive, and the scan warnings
say so. A block expires: 60 s after it starts, the next connection any scan
opens is let through alone as a control probe (`backend.block.control_probe`
INFO; no other connection starts while it is in flight). If the server takes
its session the block is lifted for every scan (`backend.block.lifted` INFO);
if it turns it away, or does not answer within the 60 s rate window, the wait
doubles, up to 30 min (`backend.block.rearmed` WARN). The pace is not kept
for the rest of the scan: a full 60 s recovery window (Postfix's anvil rate
window) without resets, refusals or a block, counted from the end of the
latest pause or block, halves it, down to no pace below 250 ms (`backend.pace.recovered` INFO), and throttling that comes back slows it
again, as TCP congestion avoidance probes for capacity after a loss (RFC 5681).
A server that turns away a share of sessions whatever the rate (an SMTP front
answering `454` to every fifth STARTTLS, a balancer with one broken backend) is
told apart by the refusals themselves: when they still come at half their
earlier share of sessions or more although the pace was not lowered, the
refused session is opened again at once, without a pause. If the server takes
it, its refusals do not depend on the rate (`backend.refusals.rate_independent`
INFO): later refusals are retried at once without slowing down further (a
refused cipher probe is requeued without the cooldown, with fewer probes at
once as before). The pace already built stays and comes down only through the
recovery windows: a fixed-window limiter also takes a session retried just
after its window rolls over, and dropping the pace would send it a burst at
full speed. If it turns that session away too, the session waits for the
cooldown, the rate window and the block as above (without slowing the pace
while the refusals count as rate-independent), so a server that blocks the
client or a tarpit costs one extra connection; and before the refusals were
found rate-independent, or once the server has refused more such retries than
it took, a rate or session limiter is still over its limit
(`backend.refusals.rate_dependent` INFO) and refusals are paced again. A scan that was
throttled or blocked carries a scan warning naming the slowest pace (and the
current one) or the block. When the scan's target then stopped answering and
the backend never took a session or answered a reset probe after this scan's
first refusal or reset, the warning says the refusals may show the target
going down instead of calling them throttling or a block, and the cipher
warnings drop their `--sleep` advice (`--sleep` cannot help a target that is
gone); exit code, SARIF, JUnit and the API `incomplete` fields are unchanged. The
addresses of one host share the pace and the block (the addresses of a mail
host usually reach the same backends), as do concurrent scans of the same
address in one process (API jobs of any tenant, targets of a mass scan, which
reach the server from the same client), and each of those scans carries the
pace warning; a scan started after the others ended starts afresh, and a
`--scan-all-ips` run keeps one pace and block for all its addresses. The block
warning, the refused-session counts and the incomplete phase ("Probes while
the server blocked this client", exit 1) are each scan's own: a scan is
incomplete only for probes of its own the block turned away, never for
another job's. Once the backend throttles the
client each further address is scanned alone, after the scans in progress. A
STARTTLS target's addresses are scanned one at a time from the start, as SSL
Labs tests a host's endpoints in turn and testssl.sh scans them one after
another; direct-TLS targets keep up to 4 addresses at once.

Scan warnings (a phase that could not complete, with its error; an incomplete
cipher list; skipped addresses) are listed in a "Warnings" section at the end of
the terminal summary. `--warnings off` hides it; `--warnings batch` also gathers
the rating warnings and inconclusive findings there instead of inline. The file
reports carry the same scan warnings whatever `--warnings` says: top-level
`scan_warnings` in JSON (absent when there are none), `<scan_warnings>` in XML,
a "Scan Warnings" table in CSV and HTML, `warning` tool execution notifications
in SARIF (`runs[].invocations[].toolExecutionNotifications`) and the test
suite's `<system-err>` in JUnit, so a missing section is explained there too.
An address a multi-IP scan could not scan (the run exits `1`) is an `error`
notification in SARIF with `executionSuccessful: false`, and a JUnit test case
`address <ip>` with an `<error type="scan_failed">` counted in `errors`; with
`--mx` the same holds for an MX host that could not be scanned (test case
`mx host <host>`) and for an address of a scanned MX host (`mx host <host>
(<ip>)`), since both make the run exit `1`, and each MX host's own scan
warnings (a cipher list a rate-limited host did not let CipherRun enumerate)
appear in the SARIF notifications, the JUnit `<system-err>` and the XML, CSV
and HTML reports prefixed with the host (`mx01.example.net: TLS 1.2 cipher
suites not enumerated ...`). A phase that could not complete and makes the
run exit `1` (every phase but the default scan's implicit HTTP header
request) is likewise an `error` notification with `executionSuccessful:
false` and a JUnit test case `phase <phase>` (`phase <phase> (<address or
MX host>)` when it failed on one of them) with an `<error
type="phase_failed">`; the implicit header request failing stays a
`warning`. A `--reqheader` value without a colon is reported without echoing it,
since it may carry a credential.

`--rdp` is handled the same way: every scan connection first performs the RDP
X.224 Connection Request offering both TLS (`PROTOCOL_SSL`) and NLA/CredSSP
(`PROTOCOL_HYBRID`) security, so servers that require Network Level
Authentication are scanned too. Like a silent target, a target whose RDP
negotiation fails is refused before any phase runs (exit 1): a server that
answers with an RDP negotiation failure names it (`connection accepted, but the
RDP negotiation failed: RDP server refused TLS security:
SSL_NOT_ALLOWED_BY_SERVER (0x2)`), as does one that only offers Standard RDP
Security, and a service that is not RDP at all (a plain TLS server answering
the X.224 request with an alert, or any other non-TPKT reply) is reported as
such instead of six "inconclusive" protocols and exit 0. The API answers it
`502 TARGET_HANDSHAKE_FAILED`, and `--probe-status` reports it, like a reply
that is not TLS, as `TlsHandshakeFailed`.

### Encrypted ClientHello (`--ech`)

`--ech` reads the `ech` parameter of the target's HTTPS DNS record (RFC 9460),
or of the `--sni-name` host when one is given (so an IP target with
`--sni-name` is looked up by that name, as a browser looks up the origin;
on a port other than 443 the record of `_<port>._https.<host>`, RFC 9460 §9.1), and offers Encrypted ClientHello with it (RFC 9849) on the first resolved
address. The verdict is its own section (terminal, `ech` in JSON, XML, CSV and
HTML); the TLS 1.3 protocol row keeps describing TLS 1.3 alone.

| Status | Meaning |
|---|---|
| `accepted` | The server decrypted the inner ClientHello with the published config |
| `accepted_after_retry` | The server rejected the published config, sent `retry_configs`, and accepted them on one retry: the DNS record is stale |
| `rejected` | The server completed the outer handshake without decrypting the inner ClientHello (no `retry_configs`, or the retry was rejected too) |
| `not_published` | No HTTPS record, or one without an `ech` parameter |
| `inconclusive` | DNS lookup, connection or handshake failure; `error_code` names it |

The report lists each published config (config ID, HPKE KEM, KDF/AEAD pairs,
public name) and any `retry_configs` the server sent. The HTTPS record comes
from the `--resolvers` servers when given, else from the system resolver. As
in RFC 9460, an AliasMode record (priority 0) is followed to its target (at
most 8 hops) and the `ech` of the lowest-priority ServiceMode record is used. A multi-IP scan reports the weakest address. The
scanner does not authenticate the outer handshake's certificate against the
public name before retrying, unlike a browser.

### TLS intolerance probes

The intolerance probes (extension, version and long-ClientHello) compare a
baseline ClientHello with a variant on separate connections. The version check sends two variants and reports intolerance if
either is refused: a ClientHello whose `client_version` is TLS 1.3 (0x0304)
without `supported_versions` (SSL Labs' TLS version intolerance; RFC 8446
Appendix D requires TLS 1.2 in answer), and a record-layer version of 0x0305. A check is only concluded when the server answers the baseline
with a ServerHello: refusing the variant (alert, close, reset or no answer
after the ClientHello was sent) is reported as intolerance only if the server
still accepts the baseline sent again right after, accepting it is tolerance,
and a refused baseline leaves the check inconclusive. Every hello names the scanned host in SNI (the baseline included), so on a server that routes by name the baseline and the variant reach the same virtual host; a baseline without SNI used to reach the default host and turned the scanned host's refusal of the probe suites into extension or long-ClientHello intolerance. Every probe hello offers the CBC, DHE and 3DES suites legacy servers are limited to besides the AEAD ones (the extended hello stays under 256 bytes), so a CBC- or DHE-only TLS 1.2 server answers the baseline. A variant that never
reaches the server (connection refused or timed out, as under rate limiting) is
retried once and then leaves the check inconclusive, as does a server that
refuses the baseline re-check; the check's details give the reason. The probes start with TLS 1.2 ClientHellos; when
the server refuses that baseline (a TLS 1.3-only server answers
`protocol_version`), the same comparison is repeated with TLS 1.3 ClientHellos
(`supported_versions`, an X25519 `key_share`, the TLS 1.3 suites, and the
ML-KEM groups listed after the classical ones, so a server that accepts only
X25519MLKEM768 answers with a HelloRetryRequest), so
TLS 1.3-only servers get real answers instead of a clean result built on two
refusals. `incorrect_sni_alerts` is SSL Labs' "Incorrect SNI alerts": the
server completes the handshake for the scanned name but also sends a
warning-level `unrecognized_name` alert (an SNI-aware server, typically Apache,
with no virtual host for that name), which Java and some IE versions treat as
fatal. It sends the ordinary hello (TLS 1.2, then TLS 1.3 if refused) and is
inconclusive when the server answers neither with a ServerHello. A fatal alert
for a name the server does not serve (Cloudflare's `handshake_failure`) is not
flagged: RFC 6066 section 3 allows aborting the handshake there. The common-DH-prime check sends a TLS 1.2 ClientHello offering only
DHE suites (by wire ID, including 3DES, DES, SEED, RC4 and ARIA suites the
bundled OpenSSL cannot offer) and reads the prime from the ServerKeyExchange,
so a server that would prefer ECDHE still reveals its DHE prime. It reports a
weak common prime only for a known shared prime of 1024 bits or less (the size
the Logjam precomputation targets); larger well-known groups such as RFC 3526
or RFC 7919 ffdhe2048 are not flagged. A server that refuses the offer with
`handshake_failure` or `insufficient_security` (no DHE) or `protocol_version`
(TLS 1.3 only) has no DHE prime and reports no issue; no answer, another
alert, or a reply outside the offer leaves the check inconclusive. It is a key
exchange weakness, not intolerance, so the terminal shows it under its own
"DH Prime Check" section (and the HTML and CSV reports in a "DH Prime Check"
table) instead of counting it among the intolerance issues that "may cause
connectivity problems"; JSON and XML keep it as `intolerance.uses_common_dh_primes`.

### JSON Contract

JSON output is versioned independently from the CLI. The canonical schema, compatibility policy, changelog, and fixtures are published in [`schemas/`](schemas/README.md).

Bundled compliance mappings carry an independent rule-pack version, primary
publication reference, review date, and runtime SHA-256 of the exact YAML.
Certificate signature rules judge RSASSA-PSS by the hash in its parameters
(reported as `rsassa-pss-sha256`; PSS with SHA-1 is prohibited like
`sha1WithRSAEncryption`). Ed25519/Ed448 signatures pass PCI DSS, GDPR and
SOC 2, and are reported outside the allowed list by NIST SP 800-52r2, HIPAA
and the Mozilla profiles, whose sources admit no EdDSA server certificates.
Certificate key sizes cover every key type: RSASSA-PSS keys (`rsassaPss`)
report their modulus and are held to the RSA thresholds in key strength,
compliance, `--policy` `min_key_size` and client simulation; DSA keys report
the size of p and are held to the RSA minimums in compliance and `--policy`
(NIST SP 800-57 equivalence), but the rating treats them as unsupported like
GOST keys (below), since no major browser accepts DSA server certificates;
Ed25519 and X25519 keys report 256 bits, Ed448 456 and X448 448 (their encoded
length) and are judged as elliptic-curve keys.
ML-DSA (FIPS 204), SLH-DSA (FIPS 205) and composite ML-DSA keys (RFC 10073,
named like `MLDSA65-ECDSA-P256-SHA512`) have no size: they are approved
algorithms with fixed parameter sets, so they pass compliance key-size rules
and `--policy` `min_key_size`. GOST keys (`gost2001`, `gost2012_256`,
`gost2012_512`) and keys of an unrecognised OID (shown as the OID) still parse,
with their HPKP pin taken from the certificate's SubjectPublicKeyInfo, but fail
compliance key-size rules closed as `Unrecognized Key Type`. A Debian OpenSSL
weak key (CVE-2008-0166) fails every compliance key-size rule as a Critical
`Compromised Key` whatever its size, since its private key is public. No major browser
accepts them in WebPKI, so a DSA, GOST or unrecognised key on the leaf or an
intermediate raises a Critical `UnsupportedKeyAlgorithm` certificate issue and
the rating grades the certificate as not trusted: grade T, score 0, certificate
score 0 (as SSL Labs does for a certificate clients cannot use). Post-quantum
keys raise no key-strength issue. The terminal shows `Key: <algorithm>` for
keys without a size.
Trust-store and fingerprint refreshes are traceable through the generated
[data provenance manifest](docs/data-provenance.md), which records their
source, revision, counts, and SHA-256 values.

Remote timing probes follow the published [timing methodology](docs/timing-methodology.md),
including sample counts, descriptive statistics, confidence intervals, thresholds,
and the conditions that produce an inconclusive verdict.

Client simulations expose a versioned compatibility contract with explicit
rustls and metadata-only limitations; see
[client compatibility profiles](docs/client-compatibility-profiles.md). Each
simulated connection is bounded by `--connect-timeout` and its STARTTLS
negotiation and handshake by `--socket-timeout` (default 10 s each; the API's
`timeout_seconds` sets both), like every other probe. The rustls ClientHello
offers only the versions, cipher suites and groups of the client's captured
ClientHello that rustls implements, never rustls' own in their place: a client
that shares no suite or group with rustls (Safari 5-8, Chrome 30 and Opera 17
offer only CBC suites) is simulated by replaying its capture, and clients that
offered only TLS 1.3 drafts (Chrome 57/65, Firefox 53/59/62) are simulated as
the TLS 1.2 clients RFC 8446 servers see. When the
server refuses a simulated client's rustls handshake and the real client also
offers suites or groups rustls cannot send (CBC, static RSA, DHE, FFDHE), the
client's captured ClientHello is replayed with the target's SNI, as testssl.sh
and SSL Labs do, and the server's answer decides: against a DHE-only server
(dh1024.badssl.com) current browsers fail with "HandshakeFailure alert: no
cipher suite ... in common", while Java, IE 11, LibreSSL and OpenSSL connect
with `key_exchange` `DH 1024` and the cipher the server picked. The profile's
`minDhBits`/`maxDhBits` apply to the server's DH prime (OpenSSL 3.5 refuses
groups below 2048 bits) and its certificate limits to the certificates in the
replayed flight. A handshake the server refuses after its ServerHello is not
replayed (the replay cannot see past a TLS 1.3 ServerHello) and is reported as
a failure. The client stays inconclusive only when the replay fails in
transport or the profile has no usable capture. Profiles that top out at TLS
1.0 (IE 8 on Windows 7, Java 7u25), which rustls cannot offer, are simulated by
replaying their capture too instead of being reported as failed. Each profile's server-key and
signature limits from the client data are enforced as SSL Labs' handshake
simulation does: an RSA leaf key outside the client's size range (OpenSSL 3.5
needs 2048 bits), an ECDSA key below its minimum, or a SHA-1/MD5 signature on
the verified chain for a client that requires SHA-2 (Chrome 101+, Edge 101+,
Android 15, Java 8u442/17/21, OpenSSL 1.1.1+) fails that client with the reason, even though the
rustls handshake completed.
`-c` simulates the newest current profile of Chrome, Firefox, Safari, Edge and
Android, ranked by the version in the profile name: Chromium 137 (Win 11) for
Chrome and Android 15, not Chrome 101 and Android 9.0, which the digits of
their short IDs (`android_90`) used to put first.
A STARTTLS scan (and `--mx`) simulates instead, as testssl.sh does, every
current profile of the service `-t` names or of any service: `-t smtp`/`lmtp`
and `--mx` the SMTP clients (Thunderbird, Apple Mail) plus Android 8.1+, Java,
Go, LibreSSL and OpenSSL; `-t imap`/`pop3` likewise; `-t ftp` also the
browsers that list FTP; every other protocol (`postgres`, `ldap`, `xmpp`, ...)
the any-service profiles only. Browsers speak no SMTP or PostgreSQL, and a
server that enforces its own ALPN (PostgreSQL 17 answers `h2` with
no_application_protocol) refused every browser profile.
Profiles that list the X25519MLKEM768 hybrid (Chromium 137, Edge 133, Firefox
137, Android 15) offer it first, so against a post-quantum server their key
exchange is `ECDH X25519MLKEM768`, as SSL Labs reports for Chrome 131 and
Firefox 135; the simulator builds its ClientHellos with rustls' aws-lc-rs
provider for this, since ring has no ML-KEM.
Each simulated client also offers the ALPN list from its captured ClientHello
(`h2`, `http/1.1` for current browsers; none for Java, OpenSSL and mail
clients), and the protocol the server selects is reported as `alpn` in JSON,
an `ALPN` column in CSV/HTML and `/ ALPN h2` in the terminal. A server that
requires a protocol the client does not offer refuses that client, as it would
the real one.
The certificate phase offers RFC 9345 delegated credentials in one extra TLS 1.3
handshake and validates any credential the server returns (DelegationUsage
extension and digitalSignature key usage on the leaf, expiry and the 7-day
maximum, offered key scheme, and the leaf key's signature). The verdict
(`not_offered`, `verified`, `invalid`, `unverified` or `inconclusive`) is shown
in the terminal and in the `delegated_credential` JSON field, XML, CSV and HTML.
No public server serving credentials was found to test against; the positive
path is tested with a local OpenSSL server. See
[delegated credentials](docs/delegated-credentials.md).

`remediate` generates configuration snippets for nginx, Apache, HAProxy, Envoy,
or Caddy. The snippet only restricts protocol versions (TLS 1.2 and 1.3) and
cipher suites (ECDHE with AES-GCM or ChaCha20), so its header names each
confirmed finding with the fix it needs, such as a library upgrade for
Heartbleed. It never changes a running service, and it deliberately leaves
inconclusive or potential findings visible for operator review. Existing output
files are protected unless `--overwrite` is supplied.

External audit status and the exact pre-audit evidence commands are tracked in
[`docs/security-audit.md`](docs/security-audit.md); the checklist is not a
substitute for an independent audit.

---

## QA

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test
cargo audit
cargo deny check
cargo +nightly llvm-cov --workspace --all-features --all-targets --locked --summary-only
cargo bench
cargo fuzz list
cargo fuzz build parsed_input
cargo outdated
```

Unused dependencies fail every build: the workspace sets Cargo's `unused_dependencies` manifest lint to `deny` (`[workspace.lints.cargo]`), because Cargo reports it from the manifest and `-D warnings` does not turn it into an error. `scripts/quality-gates.sh` runs Clippy on the whole workspace and on each reduced feature build, so a dependency used only behind a feature must be optional and enabled by that feature.

Linux CI installs `cargo-audit`, `cargo-deny`, and `cargo-semver-checks` from checksummed release binaries through a SHA-pinned action, avoiding repeated source builds. Shared contract checks compare the source content while allowing the core crate's crate-root-only nightly coverage feature attribute.

CI measures line coverage across every Rust workspace crate, feature, and target using `cargo-llvm-cov` 0.9.4. The 14-day artifact includes workspace JSON/LCOV reports, uncovered-line locations, and separate JSON plus annotated text reports per package. CI checks that the package line totals sum to the workspace total.

Coverage runs with nightly Rust and excludes inline test-harness code from the denominator. Linux CI run 47449942614 measured 91.0263109% production-source line coverage (54,005/59,329), so the CI floor is 91.02%. The current local macOS run measures 91.07%; historical per-file progress below records earlier runs and is not comparable to the current workspace denominator.

The latest full locked workspace/all-features/all-targets LLVM run, with PostgreSQL configured through `CIPHERRUN_TEST_POSTGRES_URL`, passes 6,019 tests with 63 ignored and measures 100% line coverage (59,561/59,561) and 100% function coverage; `--show-missing-lines` lists no uncovered lines. llvm-cov credits each function from its best single instantiation, and the library is compiled separately for unit tests and for the integration-test/binary targets, so tests drive every branch through one instantiation: generic `impl AsRef<Path>` entry points delegate to non-generic cores, shared test helpers replace per-test closures, and unit tests exercise the branches integration tests reach. Without PostgreSQL the same run drops to about 98.9% because the PostgreSQL repository and analytics tests skip. Top-level CLI failures after logging starts now produce exactly one structured error event: `run_cli` logs it, and `main` only writes the redacted pre-logging stderr line.

An earlier full locked workspace/all-features/all-targets LLVM run, using `cargo-llvm-cov` 0.9.4 with PostgreSQL configured, passed 5,396 main-crate tests with 11 ignored and completed all other workspace targets. It measures 99.6405597% line coverage (59,323/59,537; 214 missed), 94.8631% region coverage (57,285/60,387), and 99.9251% function coverage. Version 0.9.4 produced the same totals as 0.9.2 for this run. The run includes deterministic tests for the default ECH connector path, LOGJAM's unsupported SSL 3.0 setup path, API example-file write failure cleanup, runtime-config write-failure propagation through persistence, OCSP plus CRL dual failure, absent revocation endpoints, CLI parse/validation error paths, alert-provider HTTP error-body handling, worker shutdown-signal failure propagation, public CAA checks through a local `dig` fixture, rejection of a percent-encoded private IP in a CT log URL, XMPP STARTTLS read failures plus invalid UTF-8 responses, and private-resolution mode resolving the loopback-only `localhost` hostname. It also exercises CLI routing for all subcommands, valid/invalid worker configurations, anycast scans, every unsupported analytics export, and conflicting mass-scan sources. Certificate revocation coverage is 121/127 lines; the dual-failure test asserts structured OCSP/CRL diagnostics and confirms fixture error details are redacted. Additional tests exercise initialized and rejected alert-provider configurations, webhook address sorting with IPv4/IPv6 results, every rating/protocol/cipher/vulnerability formatter alternative, structured retry events, canceled WebSocket receive-task diagnostics, and alert-channel test success/failure outcomes. The BREACH partial-response timeout fixture synchronizes the server write before starting the client timeout to avoid scheduler-dependent failures. The report is retained locally at `/tmp/cipherrun-cov-alerts.json`; the project-wide 100% coverage target remains open.

An earlier full all-workspace/all-targets LLVM run with the same feature set passed and measured 99.46% line coverage (58,865/59,184; 319 uncovered). GREASE transport tests verify oversized peer records, deterministic timeout/reset/fatal read errors, and write errors/timeouts. The GREASE cipher builders now iterate paired fixed values; a test protects the required table length. Write failures are returned to the caller rather than ignored. Opossum's parser-timeout test exercises the certificate probe aggregator's vulnerable early exit; its OpenSSL-version probe no longer checks for a vulnerable state its implementation cannot produce. The redundant parser-timeout wrapper has been removed, and all 12 Opossum unit tests pass. A local TLS alert fixture verifies LOGJAM classifies a peer's handshake rejection as unsupported rather than as an inconclusive transport anomaly.

At commit `04b8ceef`, a local all-workspace/all-features/all-targets LLVM run passed with 4,974 main-crate tests and 11 ignored, measuring 96.376898% line coverage (56,553/58,679). Dashboard JSON tests exercise compact and pretty output and serializer failure propagation; the workspace had 2,126 uncovered lines. Artifacts are retained at `/tmp/cipherrun-cov-after-dashboard-error.json`.

The latest local all-workspace/all-features/all-targets LLVM run passes with 4,982 main-crate tests and 11 ignored, measuring 96.493858% line coverage (56,639/58,697), with 2,058 uncovered lines. OCSP's validated HTTP flow is exercised against a signed loopback responder. The advanced certificate probe performs a real no-SNI baseline handshake and its fixture detects three certificates while deduplicating alternative-host responses. DNS cache-hit tests confirm public results are reused and cached private addresses are rejected by SSRF validation. Trust-store classification checks all five platform stores against an actual bundled CA subject; display and empty-chain summary cases are covered (252/290 lines in `trust_stores.rs`). A DROWN reader test verifies a valid SSLv2 record is accumulated when its header and payload arrive in separate reads. Executor polling tests verify repeated status failures are reported once per failure streak; `src/api/jobs/executor.rs` measures 599/599 lines (100%). Inventory tests cover malformed lookup keys and verify invalid file intervals preserve the existing inventory. Policy tests cover omitted optional certificate rules and exception expiry; `src/policy/parser.rs` measures 259/259 lines (100%). Artifacts are retained at `/tmp/cipherrun-cov-after-trust-store-summary.json`.

At the current coverage worktree, the full all-workspace/all-features/all-targets LLVM run passed with 4,989 main-crate tests and 11 ignored, measuring 96.603908% line coverage (56,749/58,744; 1,995 uncovered lines). The NPN ServerHello parser now uses direct arithmetic for length fields whose wire widths make overflow impossible, while preserving all response, record, handshake, extension, and protocol-list boundary validation; `src/protocols/npn/server_hello.rs` measures 118/124 executable lines. The report is retained locally at `/tmp/cipherrun-cov-after-npn-bounded-lengths.json`.

A follow-up full workspace run passes with 4,990 main-crate tests and 11 ignored, measuring 96.613834% line coverage (56,750/58,739; 1,989 uncovered lines). The NPN parser now reads fixed offsets only after its minimum-length guard and has a test for a declared record larger than the received bytes; `src/protocols/npn/server_hello.rs` measures 119/119 lines (100%). The report is retained locally at `/tmp/cipherrun-cov-after-npn-fixed-offsets.json`.

The next all-workspace/all-features/all-targets run passes with 4,990 main-crate tests and 11 ignored, measuring 96.618826% line coverage (56,751/58,737; 1,986 uncovered lines). `ScanComparison` JSON formatting remains covered by its success-path test; its former serialization-error mapping was removed because every field uses built-in JSON-serializable values, so this serializer cannot return a data-dependent error. The report is retained locally at `/tmp/cipherrun-cov-after-json-infallible.json`.

The following all-workspace/all-features/all-targets run passes with 4,990 main-crate tests and 11 ignored, measuring 96.628697% line coverage (56,751/58,731; 1,980 uncovered lines). Certificate inventory expiry windows are bounded by `u32`, whose full range fits `chrono::Duration`; the existing `u32::MAX` test verifies the subsequent date addition still rejects unrepresentable cutoffs. The report is retained locally at `/tmp/cipherrun-cov-after-inventory-duration.json`.

The next all-workspace/all-features/all-targets run passes with 4,992 main-crate tests and 11 ignored, measuring 96.667859% line coverage (56,774/58,731; 1,957 uncovered lines). Certificate inventory row-decoding tests now exercise invalid values for each required and optional field in SQLite and PostgreSQL, asserting that diagnostics identify the field; `src/db/certificate_inventory.rs` measures 327/340 lines. The report is retained locally at `/tmp/cipherrun-cov-after-inventory-row-decode.json`.

A subsequent full run passes with 4,993 main-crate tests and 11 ignored, measuring 96.669561% line coverage (56,775/58,731; 1,956 uncovered lines). A logger test makes the drop-monitor thread panic without invoking the process panic hook, then verifies the safe structured `join_failed` event and confirms the panic payload is absent. The global report is retained locally at `/tmp/cipherrun-cov-after-drop-monitor-panic.json`; the line total for `src/logging.rs` was unchanged in this run.

The next all-workspace/all-features/all-targets run passes with 4,994 main-crate tests and 11 ignored, measuring 96.691696% line coverage (56,788/58,731; 1,943 uncovered lines). Certificate inventory coverage reaches 340/340 lines (100%): the PostgreSQL fixture now exercises count, listing, and detail query failures, and deterministic checks cover negative counts and out-of-range pagination conversions. The report is retained locally at `/tmp/cipherrun-cov-after-inventory-postgres-errors.json`.

A subsequent full run passes with 4,996 main-crate tests and 11 ignored, measuring 96.689993% line coverage (56,787/58,731; 1,944 uncovered lines; a one-line variation from the prior run). Dashboard tests exercise invalid historical scores through rating-timeseries generation and propagate a missing-vulnerability-table error through top-issue generation. LLVM reports both new error regions as covered, while the file's line summary remains 307/312 because those regions map to source lines already executed. The report is retained locally at `/tmp/cipherrun-cov-after-dashboard-errors.json`.

Linux CI run 46870821725 measured 92.902523% workspace line coverage (119,468/128,595), providing evidence for raising the gate to 92.90%; that run itself enforced the prior 92.83% threshold. A local full-workspace run with the PostgreSQL fixture and Winshock loopback handshake test measured 92.928060% (119,525/128,621).

At commit `18ab1b45`, a full-workspace run with all features, targets, PostgreSQL fixtures, and serialized Rust tests passed and measured 93.059214% line coverage (119,770/128,703). The 4,242 main-crate unit tests and enabled workspace tests passed; network-dependent integration suites remain ignored by their existing test annotations.

Commit `e94ca065` passed the same local all-workspace LLVM run with 4,254 main-crate tests and measured 93.080179% line coverage (119,864/128,775). Linux CI run `46886108622` measured 93.073328% (119,871/128,792), so the workspace coverage gate is raised to 93.00%; that run itself enforced the prior 92.90% gate.

Linux CI run `46911320552` measured 93.116447% workspace line coverage (120,299/129,192), and the local full-workspace run measured 93.127254% (120,326/129,206). The CI floor was raised to 93.10% based on that successful Linux measurement; it was a minimum gate, not a claim of complete coverage.

A subsequent local all-workspace/all-features/all-targets LLVM run passes and measures 93.131005% line coverage (120,383/129,262). Executor coverage rises from 93.066575% to 93.197970% after adding a dequeue-failure test that verifies the safe structured error event and prompt shutdown during retry backoff.

The next all-workspace/all-features/all-targets LLVM run passes at 93.148534% (120,401/129,257). `src/monitor/scheduler.rs` now measures 100% line coverage (370/370): scheduling reuses the already validated `chrono::Duration`, removing duplicate overflow conversions that could not fail after interval validation.

The latest all-workspace/all-features/all-targets run passes all enabled tests and measures 93.138764% line coverage (120,407/129,277). `src/db/analytics/scan_comparator/vulnerabilities.rs` now measures 100% (112/112): SQLite query failures are tested, and candidate indexes derived from enumerating the source vectors are used directly instead of through unreachable optional-index branches. The scheduler remains at 100% (370/370).

A subsequent full run passes and measures 93.142729% workspace line coverage (120,441/129,308). Webhook DNS resolution now has an injected resolver seam and a deterministic failure test proving unavailable DNS fails closed; `src/security/webhook.rs` measures 97.784810% (309/316).

A local all-workspace/all-features/all-targets LLVM run with the PostgreSQL fixture passed at commit `1ccea588` and measured 93.111438% line coverage (120,151/129,040). A lease-renewal failure test verifies the structured warning and safe queue error code while a scan continues; a WebSocket backpressure test verifies the structured lag warning and terminal close outcome. The 4,772-test full run after these additions passed with 63 ignored tests and measured 93.117625% line coverage (120,267/129,156). Additional TLS Certificate parser cases cover a truncated request context and an incomplete extension header; the 4,772-test workspace run still passes with 63 ignored tests and measures 93.121148% line coverage (120,279/129,164). A new delegated-credential signature-scheme test covers all supported digest mappings and rejects unknown schemes; the 4,773-test workspace run passes with 63 ignored tests and measures 93.120960% line coverage (120,289/129,175). Target validation now tests zero-port rejection and repeated trailing-dot rejection; the 4,774-test workspace run passes with 63 ignored tests and measures 93.121279% line coverage (120,295/129,181). The PostgreSQL comparator error assertion now uses `expect_err` without an unexecutable success-path panic arm; the 4,774-test workspace run passes with 63 ignored tests and measures 93.122107% line coverage (120,297/129,182). The default scan factory now has a test for propagating invalid scan requests; the 4,775-test workspace run passes with 63 ignored tests and measures 93.122320% line coverage (120,301/129,186). Scan presenter tests cover stored-result notices, post-export spacing, and the no-target export path; the 4,777-test workspace run passes with 63 ignored tests and measures 93.127254% line coverage (120,326/129,206). Coverage artifacts are retained locally under `/tmp/cipherrun-post-presenter.*`.

Cipher probe tests exercise clean peer closure, truncated TLS record headers, oversized record rejection, and the public single-cipher success path using local TCP fixtures.

The certificate formatter tests exercise certificate transparency and expiry output, per-certificate trust, empty and complete chains, trusted and untrusted platform states, OCSP stapling details, and OCSP/CRL/none revocation methods across all revocation statuses. The 35-test formatter suite measures `src/output/scanner_formatter/certificates.rs` at 282/282 lines (100%) with LLVM.

JARM coverage now directly tests malformed signature JSON, extension-list boundary cases, and incomplete ServerHello responses outside the coverage-excluded test harness. A full locked workspace/all-features/all-targets LLVM run passed 5,112 main-crate tests with 11 ignored and measured 97.801227% line coverage (57,557/58,851; 1,294 uncovered lines). The report is retained locally at `/tmp/cipherrun-cov-jarm-parser-cases.json`.

JARM extension parsing now preserves the protocol's one-byte session-ID length through offset calculation; redundant overflow and read-failure paths that cannot occur for the bounded wire fields were removed. A coverage-enabled local test also exercises a failed STARTTLS connection and verifies the probe remains inconclusive. The full locked workspace/all-features/all-targets LLVM run passed 5,113 main-crate tests with 11 ignored and measured 97.813604% line coverage (57,577/58,864; 1,287 uncovered lines). The report is retained locally at `/tmp/cipherrun-cov-jarm-wire-bounds.json`.

Logging destination fallbacks now share an at-most-once warning boundary for write and flush failures. Deterministic failing-writer tests verify stderr remains available and repeated destination failures do not repeat the fallback warning. The full locked workspace/all-features/all-targets LLVM run passed 5,126 main-crate tests with 11 ignored and measured 97.819965% line coverage (57,659/58,944; 1,285 uncovered lines); `src/logging.rs` measures 439/467 lines. The report is retained locally at `/tmp/cipherrun-cov-logging-fallback.json`.

Protocol detection now falls back to the HTTP probe when a port hint calls for HTTP and the banner connection closes cleanly before sending bytes. Loopback tests cover the EOF fallback and invalid UTF-8 status line, and STARTTLS command mappings cover FTP, XMPP, LDAP, and HTTPS. The full locked workspace/all-features/all-targets LLVM run passed 5,163 main-crate tests with 11 ignored and measured 98.111543% line coverage (57,824/58,937; 1,113 uncovered lines). The JSON report is retained locally at `/tmp/cipherrun-cov-auto-detection-serial-postgres.json`; overall coverage is still below the 100% goal.

Client simulation now isolates negotiated TLS-version mapping and key-exchange fallback selection so supported, unsupported, absent, and heuristic outcomes can be tested directly. Tests also exercise result selection from the bundled popular-client families without requiring a network connection. The full locked workspace/all-features/all-targets LLVM run passed 5,167 main-crate tests with 11 ignored and measured 98.145886% line coverage (57,857/58,950; 1,093 uncovered lines); `src/client_sim/simulator.rs` measures 313/319 lines. The report is retained locally at `/tmp/cipherrun-cov-client-sim-protocol-mappings.json`; overall coverage remains below the 100% goal.

Compliance tests now cover TLS 1.3 forward-secrecy metadata, missing-forward-secrecy findings, pattern-only cipher allow-lists, invalid certificate expiry dates, empty signature aliases, and every vulnerability severity mapping. The full locked workspace/all-features/all-targets LLVM run passed 5,171 main-crate tests with 11 ignored and measured 98.189992% line coverage (57,883/58,950; 1,067 uncovered lines); `src/compliance/checker.rs` measures 367/367 lines (100%). The report is retained locally at `/tmp/cipherrun-cov-compliance-outcomes-final.json`; overall coverage remains below the 100% goal.

Cipher probe orchestration now validates cipher-code width in a testable helper, exercises adaptive concurrency changes and empty-batch protection, and verifies the recovered-network-error event. The full locked workspace/all-features/all-targets LLVM run passed 5,175 main-crate tests with 11 ignored and measured 98.202110% line coverage (57,898/58,958; 1,060 uncovered lines); `src/ciphers/tester/orchestration.rs` measures 276/294 lines. The report is retained locally at `/tmp/cipherrun-cov-cipher-orchestration-boundaries.json`; overall coverage remains below the 100% goal.

Protocol detection integration tests now exercise empty and partial EOF banners, HTTP fallback from an unknown banner, the production read timeout, refused connections, and TCP resets while reading. The detector also omits a redundant empty-banner branch after its early return. The full locked workspace/all-features/all-targets LLVM run passed 5,175 main-crate tests with 11 ignored and measured 98.225796% line coverage (57,910/58,956; 1,046 uncovered lines); `src/protocols/auto_detection.rs` measures 159/163 lines. Four lines in that module and other workspace gaps remain. The report is retained locally at `/tmp/cipherrun-cov-auto-detection-reset-read.json`.

Mass-scan command tests also exercise serial and parallel error reporting and verify that failed per-target results are written to compact and pretty JSON exports.

The latest local all-workspace/all-features/all-targets LLVM run passed with 4,724 main-crate tests and 11 ignored, measuring 93.12% line coverage (55,261/59,344). Package reports from the same run measured `cipherrun` at 54,986/59,066 lines, `cipherrun-core` at 88/88, `cipherrun-cli` at 21/21, `cipherrun-probes` at 51/51, `cipherrun-worker` at 36/39, `cipherrun-policy` at 6/6, and `cipherrun-protocol` at 73/73; `cipherrun-data` and `cipherrun-server` contain no executable lines in the report. These package totals sum to the workspace measurement. `src/utils/mx.rs` remains at 100% (458/458), and `src/utils/adaptive.rs` now has 100% line coverage (161/161) after simplifying poisoned-mutex recovery without changing its behavior. The workspace still has 4,083 uncovered lines and is not fully covered. Earlier workspace measurements in this document use a different coverage denominator and are not directly comparable. Coverage artifacts are retained locally under `/tmp/cipherrun-coverage-adaptive.log`.

At commit `093f7684`, the local all-workspace/all-features/all-targets LLVM run passed at 93.476378% line coverage (121,939/130,449). A raw TCP WebSocket integration test sends an invalid compressed-frame flag to both global and scan-specific streams, verifies clean closure, and checks their structured receive-failure events. The next local full run passed at 93.476994% (121,937/130,446) after removing a redundant pre-wait monitor state check; `Notify::notify_one` stores a permit when shutdown is requested before a waiter exists. The following full run passed at 93.489456% (122,000/130,496): a loopback test now exercises both bulk client simulation APIs and their failure results using the embedded current-client profiles. CI runs these tests in its workspace job and enforces the 93.47% floor.

Certificate monitor tests verify CT discovery from allowlisted SANs when the certificate has no common name, including normalization of suffix and DNS-name casing, rejection of an IP spelled in a dNSName under a name suffix, and iPAddress SANs matched against allowlisted addresses and existing IP inventory targets.

Scan comparison tests exercise vulnerability fetch success and safe database error mapping through the PostgreSQL backend using an isolated temporary schema.

Windows TCP tests drain complete TLS request records before fixture shutdown, and the Winshock malformed-handshake fixture keeps its socket open until the client consumes the TLS alert. This avoids reset timing hiding the expected classification.

Linux CI run 46862339198 for commit `5571eaec` measured 92.83767578763764% workspace line coverage (119,224/128,422) and passed the 92.81% gate. A focused LLVM run measured `src/error.rs` at 100% (308/308) with its 24 focused tests; the workspace gate is raised to 92.83% based on that CI artifact.

Compliance argument validation tests set a supported compliance output format before asserting invalid policy formats and severities, so each validation path is reached directly.

Authentication middleware integration tests also send malformed percent-encoded API-key and stream-ticket queries through the protected route and verify that both fail with `400 Bad Request`.

Vulnerability CSV generation writes to an in-memory byte vector, so its writer invariant is explicit instead of carrying an unreachable I/O error return path.

API server command tests load a temporary SQLite configuration, run migrations, assert that configured persistence returns a SQLite pool, and verify the structured `api_server.persistence.enabled` event.

Stats route test fixtures insert rows through the database pool abstraction and its backend-aware bind values, avoiding SQLite-only pool downcasts. The focused stats route suite passes all 7 tests with all features enabled; focused LLVM coverage measures 273/277 lines (98.56%), with the four missed source locations belonging to the executed tracing span field macro.

Anycast detection tests cover successful but incomplete scan evidence: missing certificate fingerprints, cipher preferences, and supported protocols remain an uncertain result instead of a false anycast classification.

The focused error test suite passes 24 tests, and `src/error.rs` measures 100% line coverage (308/308) with LLVM. The `TlsError::observability_code()` test exercises all 28 error variants and verifies their stable, non-sensitive telemetry codes.

Error conversion tests also verify CSV, template, and TOML conversion prefixes, OpenSSL handshake failures, cancelled task joins, and failed CSV finalization retain actionable context and map to stable telemetry codes.

Scan presenter export coverage now also uses a stored scan ID, exercising the user notice and spacing shown after a successful JSON export.

Scan presenter tests also exercise both passing and failing compliance reports through the public presentation path, including the policy failure exit code.

ServerHello parser tests reject malformed record/handshake types, oversized declared lengths, and truncated fields; they also verify TLS 1.1 parsing and secure renegotiation. A shared checked-offset helper preserves overflow errors and has a direct overflow test. The focused all-features LLVM run passes all 25 ServerHello-related tests.

Monitor daemon tests also verify certificate retrieval failures do not send scan-failure alerts when every alert threshold is disabled, while the enabled-threshold path continues to emit its alert.

PostgreSQL scan-lookup tests launch a filtered child test without the optional database URL, verifying that local runs skip the integration path cleanly while CI runs it against PostgreSQL.

Rating-change tests insert fixture scans and ratings through the database pool abstraction, avoiding an unreachable SQLite-only downcast while exercising the same insert path used by the storage layer.

Certificate inventory routes collect presenter results through one helper; a malformed stored SAN now has a route-level collection test that verifies the page fails with a safe internal-server error.

Teams webhook tests run the loopback Axum server through a named async task and stop it with graceful shutdown, covering request serving and task completion alongside successful and failed delivery outcomes.

Scanner summary tests cover response-only target fallback for malformed host/port input and emit CDN/load-balancer summary rows through the full summary formatter.

Ticketbleed ServerHello parser tests cover non-handshake and unrelated handshake records, marker-length classification, truncated record/handshake headers, and incomplete session IDs. Its fixed-width length reads now rely on the enclosing header bounds, removing impossible "length truncated" errors while malformed and truncated input still returns parse errors.

Ticketbleed obtains a real TLS 1.0-1.2 session ticket from a full OpenSSL handshake (read from the encoded session), then resumes it on a new connection with a 16-byte Session ID, offering the cipher suite of the ticket's session first (a server resumes only a session whose suite the client offers, so a session on a suite outside the probe list, such as ECDHE-RSA-AES256-SHA384, NULL-SHA256 or an anonymous suite, used to leave the check inconclusive): an echo of that ID with extra bytes is vulnerable, an exact echo or a fresh ID is not, a server issuing no TLS 1.0-1.2 ticket or refusing TLS 1.2 and lower with a protocol_version alert (TLS 1.3-only) is not applicable (not vulnerable), and a failed handshake or a resumption answer without a ServerHello is inconclusive. A server whose highest protocol is SSL 3.0 (which the bundled OpenSSL cannot handshake with) is probed as testssl.sh does, over its own protocol: answering a hello that offers a session ticket without the SessionTicket extension (RFC 5077 §3.2) it is not vulnerable; one announcing tickets over SSL 3.0 stays inconclusive. (The probe used to look for NewSessionTicket in the server's first flight, where no server sends it, so every server was reported as issuing no ticket.)

CRIME offers DEFLATE and SPDY over NPN in TLS 1.2 hellos; a hello that gets no byte within 3 s is sent once more on a new connection (a server that serves one connection at a time, such as `openssl s_server`, leaves it queued behind the other vulnerability tests), and one silent twice stays inconclusive; a protocol_version alert to them (a TLS 1.3-only server, which has neither TLS compression nor NPN) counts as compression disabled, so the finding is not vulnerable instead of inconclusive, as in testssl.sh.

Target URL parsing treats a successfully parsed HTTP(S) URL's hostname as a URL-parser invariant; the existing target parsing test exercises that access without retaining an unreachable missing-host error branch.

Linux CI run 46836937617 for commit `0bc4ad81` measured 92.80184792108878% line coverage (118,920/128,144 lines) and passed the 92.79% gate. The current Linux CI run 46839641568 for commit `7201d810` measured 92.804812396133% (118,947/128,169 lines), supporting the updated 92.80% gate. It confirms `src/monitor/alerts/teams.rs`, `src/api/routes/certificates.rs`, `src/commands/api_server.rs`, `src/db/analytics/change_tracker/ratings.rs`, `src/db/analytics/scan_comparator/mod.rs`, `src/api/middleware/auth.rs`, `src/cli/compliance_args.rs`, `src/output/csv.rs`, `src/utils/network/target_names.rs`, `src/certificates/validator/expiration.rs`, and `src/vulnerabilities/ticketbleed/server_hello.rs` at 100% line coverage. The previous report, run 46834718497 for commit `1d149d81`, measured 92.80000000000001% (118,900/128,125 lines). Earlier, run 46806461967 for commit `eedae1c8` measured 92.7846161783559% (118,681/127,924 lines). Run 46813356108 reports `src/logging.rs` at 90.98% line coverage (1,130/1,242); the text-sanitizer tests exercise record-ending and interior newlines. Linux CI run 46769352417 measured 92.209914942237% (116,214/126,032 lines), passing the 92.20% workspace gate; adaptive-controller tests exercise the bounded-duration selection and test-writer flush; scanner initialization tests cover explicit-port precedence, STARTTLS fallback for IP literals without DNS, and custom DNS resolution through a loopback UDP fixture; the prior run 46102271507 measured 92.206184585353% (116,201/126,023 lines); the prior run 46100672630 measured 92.185614480788% (116,117/125,960 lines); CI now enforces a 92.80% minimum while the project continues to close the remaining uncovered lines. Local GREASE TCP fixtures exercise all four production probe variants against a server rejection and cover a connection-refused outcome; `src/vulnerabilities/grease/client_hello.rs` has 94.91% line coverage (559/589); its tests also cover oversized ClientHello encoding, excessive SNI length, silent peers, partial responses followed by EOF, complete ServerHello acceptance, and bounded unexpected-response previews. JARM unit tests exercise signature database loading from valid, malformed, and missing files, plus production probe outcomes for connection refusal and a TLS alert. Paused-time loopback fixtures verify that JARM response reads time out cleanly both before receiving data and after preserving a partial TLS record. Per-scan WebSocket tests verify terminal failure and cancellation messages are delivered before the stream closes; a live upgrade test also asserts that connection-established and connection-closed events are emitted as structured JSON. `src/api/ws/progress.rs` measured 81.30% line coverage (652/802) in Linux CI run 46052036758. Mass scanning now has network-free serial and parallel tests proving invalid targets remain individual per-target errors rather than aborting the whole batch. `src/scanner/mass.rs` now has 93.80% line coverage (635/677), and `src/fingerprint/jarm.rs` has 85.05% (552/649). DROWN SSLv2 probe tests verify both ClientHello encodings byte by byte, including record/cipher/session/challenge lengths and distinct challenge patterns; `src/vulnerabilities/drown/sslv2.rs` now has 78.50% line coverage (157/200). Anycast result aggregation now has an injectable resolved-address seam, with tests for empty DNS results and multiple address failures that must remain visible in a partial scan report; `src/utils/anycast/mod.rs` has 87.47% line coverage (775/886). A local TLS fixture drives all three production BREACH probes and verifies compressed responses, reflected markers, sensitive-pattern detection, and the potential-exposure verdict; `src/vulnerabilities/breach.rs` now has 90.49% line coverage (352/389). Loopback tests also exercise successful TCP connection checks and both successful and rejected socket-timeout configuration. Transport error classification tests distinguish resets, EOFs, refusals, and timeouts from TLS alerts and protocol rejections; `src/utils/network.rs` now has 83.72% line coverage (437/522); tests also cover the legacy-probe configuration defaults. An isolated PostgreSQL fixture also verifies empty and populated leaf-certificate lookups, including SAN and key-usage decoding; `src/db/analytics/change_tracker/mod.rs` now has 77.34% line coverage (447/578). Linux CI run 46052036758 for commit `0bf816bb` measured 91.927773% (114,599/124,662 lines); Linux CI now enforces a 91.92% floor and publishes its measured workspace percentage in the GitHub Actions step summary and archives the detailed LLVM JSON and LCOV reports as a 14-day run artifact (`rust-coverage-<run-id>`). Download that artifact to inspect file-level and region-level coverage gaps. The README local coverage command and Linux CI use the same 92.68% floor. The CI step writes its measured percentage before applying the threshold and archives JSON/LCOV reports even when the gate fails. CLI validation tests cover every safe-profile vulnerability and compliance conflict, each multi-IP output and target restriction, incompatible baselines, invalid delays and fingerprint formats, API network-option constraints, warning modes, color overrides, and mass-report formats. SQLite migration rollback tests cover missing down files, failed rollback SQL with preserved migration state, and missing migration ledgers. New SSLv2 record-reader tests exercise empty, partial, three-byte-header, TLS-shaped, timeout, complete, and oversized responses using a loopback peer, and ClientHello length encoding and overflow; `src/protocols/tester/sslv2.rs` now has 100% line coverage (198/198). A focused CLI test also covers STARTTLS IP override resolution, operational failure reporting, and JSON file output without external network access. API server command tests cover optional persistence, SQLite pool initialization with migrations, and malformed database configuration. The API server command also verifies missing credentials fail before listener startup. Webhook retry tests cover transient HTTP status codes and ensure permanent client errors are not retried. Cipher phase tests inject per-protocol results to verify unsupported/QUIC filtering, isolated failures, non-empty result storage, and a structured WARN event with stable fields. The Winshock record reader now has paused-time tests for empty timeouts and for preserving partial bytes when a follow-up read times out. `src/cli/starttls_args.rs` now has 100% line coverage (338/338), including every protocol alias, flag, port default, and unknown input. `src/compliance/loader.rs` now has 100% line coverage (122/122), including invalid YAML, invalid expressions in every regex field, and custom file loading failures. Anycast summary writer tests now inject failures through per-IP results and unique-certificate output, verifying propagation at every rendered step. Worker logging tests also verify durations beyond the JSON integer range saturate to `u64::MAX`. The scan executor now has a network-free running-job test that verifies lease-renewal diagnostics while scan execution remains pending. CRIME TLS record reading also has a deterministic paused-time test for returning partial bytes when the follow-up read times out. DROWN SSLv2 record reading tests now cover all recoverable read errors after partial data. Monitoring daemon tests inject a certificate client to verify target validation, scan inventory updates, certificate-change alerts, and safe fetch/expiry failure handling without network access. Scan executor tests inject a network-free scan session and verify its lifecycle order, progress milestones, initialization failure handling, scanner construction/run failures, and production scanner construction. CVSS tests also capture the negative-score warning as JSON and assert its severity, stable event name, score, and fallback fields. TLS rating tests cover QUIC neutrality, key-exchange and weak-cipher penalty thresholds, certificate grade overrides, and confirmed vulnerability penalties across all severities. `src/rating/scoring.rs` now has 100% line coverage, including the no-weak-cipher penalty path. The compliance route success response is tested through an injected runner and `src/api/routes/compliance.rs` now has 100% line coverage (264/264). Stream-ticket tests cover malformed and oversized tokens, invalid signatures and claims, expired or scan-mismatched tickets, single-use enforcement, issued-claim mismatch, expired-entry cleanup, capacity limits, and secure-random/serialization failures. A signing failure during ticket issuance also verifies no ticket is persisted. API error response tests also verify the not-found builder and explicitly flush the captured structured error writer. Scan executor logging tests call the captured writer flush implementation directly. Executor finalization tests cover successful result persistence and completion metrics, a redacted result-store failure outcome, a cancellation racing with final status persistence without publishing a false completion, and a final-status persistence failure that suppresses terminal progress and webhooks. Scan WebSocket tests also verify periodic ping frames on per-scan streams and processing of client Ping, Pong, text, binary, and Close frames. CT streamer tests also verify an HTTP 503 batch failure is retried, logged with a safe structured event, and does not expose the endpoint URL. Analytics command test fixtures serialize SQLite paths as TOML values so Windows backslashes remain valid. PostgreSQL protocol-comparison integration coverage now checks added, removed, unchanged, and preferred-protocol changes against an isolated schema. The same fixture drops its isolated table to verify query errors retain comparison context. PostgreSQL rating-comparison tests exercise added, removed, and changed components plus query-error propagation against an isolated ratings schema; the SQLite error path is also covered. PostgreSQL change-tracker tests also execute every change-source query against isolated tables. Reverse PTR tests use an isolated loopback DNS server to verify IPv4 and IPv6 forward confirmation, invalid PTR hostnames, empty PTR answers, and mismatched forward records. Scan executor coverage now verifies retry scheduling failures produce a failed outcome and a redacted structured event. Job storage construction tests exercise successful owned and borrowed `PathBuf` inputs as well as a filesystem creation failure. Adaptive-controller tests cover retry-limit getters and poisoned-mutex recovery with a structured warning event. `src/constants.rs` now has 100% line coverage, including every handshake-name mapping and both SSL 2.0 version encodings. Curve database tests cover its empty fallback, ignored blank/comment lines, and malformed embedded-data error wrapping; `src/data/curves.rs` now has 100% line coverage. Heartbleed classification tests cover short valid responses below the suspicious-size threshold, small valid leak warnings, and malformed responses. DROWN read tests also cover an SSLv2 header whose declared body is truncated by peer EOF. Its timeout fixture signals the peer after the read deadline instead of leaving a fixed long-running sleep in test code. `src/vulnerabilities/heartbleed/heartbeat_probe.rs` now has 100% line coverage. `src/api/jobs/storage.rs` now has 100% line coverage; its tests verify successful persistence and reload of completed jobs, error paths, and that a failed atomic persist leaves an existing destination directory intact. `src/utils/dns_cache.rs` also has 100% line coverage, including both cleanup-threshold outcomes. `src/protocols/intolerance/orchestration.rs` now has 100% line coverage: detection, clean and inconclusive outcomes are verified for all checks, with SNI alert and common DH prime classification tested independently. Loopback TLS 1.2 tests cover weak-prime detection behind an ECDHE preference, a strong common prime, a DHE-less server, and refused or silent connections. Intolerance network tests cover partial replies, EOF, timeout handling, and the bounded response buffer. A direct stats-route test also verifies that the captured log writer flushes successfully. Target parsing tests cover malformed URLs, bracketed IPv6 addresses with and without ports, invalid IPv6 ports, and warnings for malformed IPv6 input. The malformed IPv6 warning test explicitly flushes its captured event writer before parsing the structured event. The security input validator also has a direct rejection test for malformed unbracketed IPv6. STARTTLS port mapping tests cover POP3, NNTP, XMPP, XMPP-server, and PostgreSQL defaults. Webhook SSRF tests verify public DNS results are accepted and ordered with IPv4 first. NPN probe tests verify a valid ServerHello without the NPN extension is reported as not supported. Compliance framework-source tests cover valid on-disk YAML and missing, oversized, invalid UTF-8, malformed YAML, invalid metadata, and unknown-ID outcomes. Analytics CLI tests exercise compare, changes, trends, and dashboard behavior against an empty SQLite history in terminal and JSON modes; Windows paths in its TOML fixture are serialized safely. Scan comparison also verifies a missing second scan is reported after the first scan has been fetched. CVSS tests verify all metric enums, severity boundaries, score labels, and predefined TLS vulnerability vectors, including the low-severity, low-privilege, and changed-scope string mappings. The API request middleware test captures the structured completion event and verifies request-ID correlation, route-template normalization, status, duration, and omission of dynamic path values. Scan result route tests also verify failed and cancelled jobs return distinct safe diagnostics without exposing private failure details. Idempotency-Key validation tests cover missing, valid, duplicate, empty, oversized, and invalid-byte header values. Scan creation logging tests capture the structured queued event and verify outcome, duration, and hostname minimization. Scan route tests also cover successful results retrieval and the successful cancellation of a queued job. They also verify missing completed results map to an internal error without exposing the scan target; the queued-event test exercises a valid idempotency key and confirms it is not logged. The WebSocket route test confirms a client without either an API key or one-use ticket receives HTTP 401. Stream-ticket route coverage now verifies owner-scoped ticket issuance, single-use consumption, and replay rejection. Ownership tests also confirm a different principal receives 404 for ticket creation and WebSocket access. Panic-hook event tests verify structured diagnostics retain a static error code and source line without exposing panic payloads. Subscriber lifecycle event tests also verify stable structured fields for initialization and reuse. Scan cancellation tests cover a lost queue race, safe cancellation logging, and the administrator authorization path. GitHub Actions exposed a small Linux-versus-local coverage difference at the 90.67% gate, so CI now uses a 91.24% floor. GREASE outcome tests verify connection errors and missing test evidence remain inconclusive. Additional CA loading falls back to DER when OpenSSL returns an empty PEM bundle; local tests cover PEM, DER, ignored invalid files, and empty directories. SQLite change-tracker tests cover added, removed, increased, decreased, and same-score rating changes plus overall rating changes. They also verify a missing ratings table returns a contextual query error. `src/scanner/multi_ip/progress.rs` now has 100% line coverage, including default construction and singular/plural consistency summaries. `src/fingerprint/server_hello.rs`, `src/output/probe_status.rs`, `src/protocols/renegotiation/client_hello.rs`, `src/starttls/sieve.rs`, `src/scanner/orchestration/multi_ip.rs`, `src/vulnerabilities/ticketbleed/read_io.rs`, and `src/scanner/aggregation/mod.rs` now have 100% line coverage; Ticketbleed record reads cover full buffers, timeouts, EOF, partial records, and oversized-record rejection; session-ticket extraction also scans across TLS records and handshake messages and handles empty and non-handshake responses; ServerHello tests verify detection requires bytes beyond the client session marker; DROWN SSLv2 reader tests cover oversized responses, immediate EOF, empty or partial read timeouts, and injected read errors; received session tickets larger than the TLS u16 extension limit are rejected during ClientHello construction; protocol model tests also exercise writer flush behavior in both the root crate and standalone protocol crate; the tests cover malformed record and handshake framing, truncated ClientHello capture fields, extension blocks and headers, and invalid SNI/vector lengths, complete/truncated/oversized renegotiation records, truncated fields and extensions, serialized ClientHello record/handshake/extension lengths, maximum u16 CCS record length rejection, Sieve negotiator constructors, serialization bounds, extension ordering, every alert description, CR/LF/ESC injection including a trailing LF in text logs, empty-queue executor startup and shutdown events including a closed shutdown signal channel, immediate shutdown before startup with structured started/draining/shutdown event assertions, and requeueing a job when shutdown interrupts slot acquisition, containing and logging a panicked scan task while the executor continues dispatching, both short-input and UTF-8-boundary paths in terminal error formatting, and BEAST SSL 3.0 CBC and non-CBC classification. A SQLite certificate-comparison test also verifies typed errors for invalid stored values in 14 certificate columns. SQLite child-row persistence tests also verify that failed vulnerability and rating inserts preserve their operation context. Empty child collections are verified as no-op persistence operations. Certificate parser tests also exercise mTLS configuration retention and STARTTLS host, protocol, and server-mode options. Certificate chain, leaf, and SHA-256 pin tests use a local TLS peer, so those API paths no longer require external network access. A loopback SMTP peer also verifies certificate retrieval after STARTTLS and the safe error path when the server rejects negotiation. OpenSSL certificate-phase tests use executable local stubs to verify PEM parsing despite a nonzero exit, stderr diagnostics on failure, and rejection of malformed PEM. Parser fixtures cover RSA, EC, DSA, Ed25519, Ed448, and fallback handling for unsupported public-key algorithms. The run also covered HTTPS CRL distribution-point extraction, missing distribution-point handling, and rejection of unsupported LDAP URLs, DROWN SSLv2 buffer/error classification, including loopback reads of TLS replies, incomplete headers, and complete records, OpenSSL STARTTLS protocol mappings, IRC CAP LS continuation-limit rejection, fragmentation, truncated records, invalid feature-detection responses, Winshock TLS EOF/timeout handling, including direct EOF, partial-record, empty-buffer, and read-error propagation tests for the async record reader, MySQL banner versions and declared-length validation, SQLite scan-repository error mapping, PostgreSQL scan-repository and certificate-comparison success/error paths, PostgreSQL history pagination, ordering, principal/tenant filters including null tenants, valid and malformed history-row fields, PostgreSQL connection-pool health, insert/upsert and optional-ID queries, owner-filtered top domains, and every typed bind value, PostgreSQL certificate inventory expiry/hostname/owner filters and ordering, tenantless access, normalized fingerprint lookups, and owner denial, CRIME ServerHello compression classification and malformed NPN extension handling, SQLite migration ordering, idempotence, rollback, and malformed migration diagnostics, Heartbleed response framing, worker startup configuration/database and logging-initialization failures, plus structured worker completion and redacted failure events, GREASE ClientHello generation, SNI behavior, alert outcomes and oversized-record rejection, renegotiation ServerHello extension parsing, missing-scan comparator failures, safe OCSP AIA URL extraction across non-OCSP methods, unsupported schemes, and credential-bearing URLs, TLS Feature must-staple parsing, OCSP Stapling ServerHello and CertificateStatus framing, trust-chain issuer and CA-subject mismatch rejection, CLI help, pre-logger parse-error, and STARTTLS-only argument-validation paths, default JA3/JA3S/JARM database loading, continuation of the fingerprint phase when JA3/JA3S/JARM connections fail, certificate signature fallbacks for DER bytes, serialized metadata, and empty chains, non-UTF-8 W3C trace header rejection, and global plus owner-scoped API statistics recording. Health readiness tests also cover partial active/queued counter failures, assert that degraded status identifies the failed counter, and verify backend error text stays redacted. Prometheus scrape tests capture WARN events for active and queued scan gauge failures, validate their stable operation/error fields, and ensure backend messages are omitted. Rate-limit tests cover every health and documentation bypass path and prove those requests do not consume the authenticated caller quota. A clone regression test verifies limiter copies share quota state and retain the configured limits. Cipher preference discovery also verifies a remote server that rejects every offered suite returns an inconclusive empty preference. Logger initialization is exercised in isolated child processes for JSON and text output, idempotent subscriber reuse when a different file destination is requested, and stderr fallback after file-destination failure. A same-process guard-drop test verifies that the structured shutdown flush event is emitted. Scanner initialization log capture explicitly propagates its dispatcher through the async future and is verified under parallel test execution. The structured unknown protocol-version warning is tested in both the application and standalone protocol crate. Both tests also exercise the captured writer flush path. ECH coverage exercises a valid HTTPS record from an isolated UDP DNS resolver and rejection of a provider without TLS 1.3 suites. Linux CI verifies rejection of persisted job files whose filename is not valid UTF-8 and runs the PostgreSQL paths against 19.0, the newest active release reported by `eol-cli`. FileJobStorage tests cover corrupt individual reads, mismatched path/payload IDs during discovery, and filesystem failures on delete and save. A focused middleware test also verifies that a valid W3C `traceparent` rejected because no OpenTelemetry layer is installed produces a redacted warning while the request succeeds. A monitor initialization test verifies structured error outcome, stage, duration, and redaction when alert-manager construction fails. A closed scan semaphore test verifies the monitor emits a structured skipped outcome and still completes the scan cycle. The invalid-domain scan-cycle test also asserts a structured target-validation failure with duration and outcome while keeping the target out of logs. Repeating a cycle before its next scheduled time is verified not to start another scan. A monitor test also verifies the alert-test API preserves each channel result independently. The CT sink path verifies discovery remains a no-op until a suffix allowlist is configured.  Loading the domain list also asserts the structured inventory event and count. The two 30-second rolling-file load tests run under `cargo llvm-cov`; regular `cargo test` continues to skip them. Multi-IP orchestration tests cover probe-only report retention and the all-failed aggregation error.  Executor clone tests verify that worker copies share shutdown and progress channels. The production scan-session adapter also exercises initialization failure and probe-only scan results against a loopback DNS fixture. A deterministic blocking scan session also verifies cancellation requested after startup aborts the active scan and publishes the cancelled terminal state. Another blocking-session fixture verifies transient queue failures during status polling emit one redacted warning per failure streak while the scan continues. The PQC code scanner rejects unsupported file types with a typed input error, reports invalid static regex patterns with their names, and propagates pattern-table errors. `src/pqc/scanners/code_scanner.rs` now has 100% line coverage. Directory scans recurse into source folders and exclude vendored code. A regression test verifies the scanner stops when its 10,000-file limit is exceeded. Scanner tests also verify missing-root and unreadable file/directory errors propagate. JSON output tests verify serialization failures propagate in both compact and pretty formats. Multi-IP JSON tests also verify safe handling of malformed serialized shapes; `src/output/json.rs` and `src/db/repositories/scan_repository.rs` now have 100% line coverage. The floor must rise as uncovered paths receive tests; the target is 100%. API-state tests also verify that hourly request buckets, timestamp histories, and audit events discard only their oldest entries at configured memory limits, and that legacy unscoped metric helpers stay isolated from tenant-scoped counters. Webhook-secret loader tests also verify missing-file errors, the 4 KiB size cap, and rejection of group/world-readable files on Unix. API-state coverage also verifies the configured secret and file-backed job storage are wired into the executor/queue, and that per-principal metrics stop allocating entries at their 10,000-principal limit. Histogram tests also preserve total latency/count values for scans and responses beyond the largest configured bucket without writing out-of-range samples. Additional tests fill the per-principal request and scan histories to their limits and confirm expired global timestamps are pruned on the next update. Malformed IPv6 target validation is tested for a structured warning without reflecting the supplied target. `src/vulnerabilities/robot.rs` now exercises a complete local RSA ClientKeyExchange probe and connection-failure path, reaching 91.73% line coverage (388/423). Ticketbleed parsing tests cover record-length overruns and partial headers following valid records; `src/vulnerabilities/ticketbleed/session_ticket. Client CA parsing accepts the valid 9-byte empty authority list and reassembles handshakes split across TLS records; `src/protocols/client_cas/parser.rs` now has 80.62% line coverage (208/258). Protocol feature detection now has loopback coverage for a valid ServerHello, alert response, and connection failure; `src/protocols/tester/feature_detection.rs` has 80.88% line coverage (368/455).rs` has 76.00% line coverage (209/275). Fallback SCSV tests cover malformed and mismatched alert records, short/failed/timed-out reads, and peer EOF during a TLS record; `src/protocols/fallback_scsv/network.rs` now has 79.39% line coverage (339/427). NPN ServerHello parser tests now cover complete protocol lists, empty extension blocks, malformed record/handshake/extension bounds, invalid protocol UTF-8, zero-length names, and the 100-protocol cap; `src/protocols/npn/server_hello.rs` has 88.35% line coverage (235/266). CA store tests now verify every platform alias, empty-store shape, malformed PEM, and invalid certificate DER; `src/data/ca_stores.rs` has 94.57% line coverage (209/221). Trust-chain tests now accept an exact stored self-signed CA and reject mismatched or unparsable intermediate signatures; Generated local certificate chains also verify successful additional-CA trust and rejection of a validly signed but untrusted root; `src/certificates/validator/trust_chain.rs` has 87.82% line coverage (548/624).

POODLE detection now routes SSLv3 negotiation, CBC connectivity, malformed-record probes, and timing measurements through a production network backend; deterministic probe tests exercise all six variant decisions without external network access.

JARM malformed probe-count tests capture and assert the structured WARN event, stable event name, and expected/actual probe counts. Remediation command tests cover the production file-output execution path, format normalization, confirmed-finding annotations, output-size limits, safe overwrite behavior, and filesystem failures. `src/commands/remediation.rs` now has 100% line coverage. Opossum tests also exercise both TLS probe paths against a local self-signed server. CT client tests cover reversed entry ranges and retry exhaustion after repeated server failures. They also verify client errors are not retried and oversized STH bodies are rejected. CT statistics tests verify bounded source tracking, overflow behavior, counter creation, and zero-rate snapshots. Compliance checker tests cover cipher allow/deny combinations, key and signature constraints, certificate validation, and expiration warnings. LDAP STARTTLS tests cover BER short/long lengths, truncated and overflowing encodings, malformed responses, and rejected server responses. Network tests cover plain-TCP passthrough when STARTTLS is disabled and typed SMTP negotiation failures. Winshock TLS record-reader tests cover complete and fragmented record bodies and reject payload lengths that exceed the fixed buffer. STARTTLS response tests cover connection closure, unterminated and oversized lines, invalid UTF-8, malformed status codes/separators, multiline status changes, and missing final lines; `src/starttls/response.rs` now has 100% line coverage after removing unreachable overflow and slice-validation branches while preserving the line-length cap. ClientHello builder tests exercise record, handshake, and extension length encoding; `src/protocols/handshake/client_hello/encoding.rs` now has 100% line coverage, with private placeholder offsets treated as builder invariants. Debian weak-key tests check the `openssl-vulnkey` modulus hash against Debian's own example keys (openssl-blacklist `examples/bad_x509.pem` and `bad_rsa_4096.pem` are listed, `good_x509.pem` is not), validate the embedded table layout, and scan a local server whose certificate uses the weak 4096-bit key (`debian_weak_key: true`, grade F) next to one with a fresh key. DROWN and Winshock record-reader tests cover full buffers ending in partial headers, while DROWN also uses Tokio virtual time to cover an idle-peer timeout without a real-time delay. Scripted complete-record reads verify both readers return without waiting for another frame. The DROWN timeout fixture synchronizes peer acceptance and closes through an explicit post-timeout signal. Cipher phase tests verify unsupported protocols and QUIC are filtered before network probing. A closed-port case confirms failed cipher probing leaves the phase successful with no false cipher summary. Cipher aggregation tests cover matching server-order consensus, preferred-cipher agreement, disagreement handling, and deduplication across successful backends. `src/scanner/aggregation/ciphers.rs` now has 100% line coverage, including NULL, export, and low-strength counts plus empty preference handling. Cipher formatter tests cover strength colors, optional details, summary rows, and ordered protocol comparison output. Cipher preference tests parse ServerHello selections and verify malformed, truncated, or invalid cipher inputs fail safely. Scan diff tests cover findings added or removed between scans, absent/present rating fallback, and the corresponding terminal output. The Linux CI line-coverage floor is now 92.90% and will rise as uncovered paths are tested.
JARM probe tests cover empty middle-out cipher ordering, disabled ALPN, and supported-version lists without TLS 1.3.
Winshock's end-to-end test also completes a successful TLS handshake against a local self-signed fixture and checks the non-Schannel classification. A scripted TCP fixture also sends the intentionally malformed ClientKeyExchange and verifies that a TLS alert is classified as handled.
CI runs Rust test harnesses with `RUST_TEST_THREADS=1` because tests create scoped tracing subscribers. The quality-gates script applies this default itself, including when the release workflow invokes it; dedicated logger stress tests still exercise concurrent writes and queue backpressure.
PQC scanner tests also verify the recursive walker safely ignores non-directory paths.
Ticketbleed parser tests verify that a declared handshake body cannot cross its
containing TLS record when extracting or checking a session ticket.
Scanner summary tests cover response-only targets, probe status, batched warnings,
certificate validity, JA3 threat levels, ratings, and absent or negative CDN/LB results.
Certificate expiration tests cover independently invalid dates, near-expiry warnings,
warning suppression, invalid or not-yet-valid intermediates, and a valid
intermediate with an expired self-signed root.
The focused Rust coverage run passed all 6 prior expiration tests and measured
`src/certificates/validator/expiration.rs` at 99.60% (246/247 LCOV lines); one
closing-brace source-mapping line remains uncovered.
ClientHello capture tests exercise the public fingerprint path and oversized
supported-group, signature-algorithm, ALPN-name, and ALPN-list inputs;
`src/fingerprint/capture.rs` measured 100% (157/157 LCOV lines).
Padding-oracle tests cover the full CBC-support status merge table, transport
error classification, and the explicitly inconclusive timing-analysis result.

Recent coverage cases also verify signed webhook retries through the production URL validator and HTTP client, prove completed scan finalization delivers its signed webhook only after persisting the completed state, and verify failed finalizer webhook attempts are logged without exposing the URL; they also cover big-endian renegotiation write bounds including `usize` to `u32` overflow, direct rejection of unknown compliance severities, `Default` implementations for client CA and HTTP header scan phases, non-handshake records ignored while locating ServerHelloDone, empty IRC replies and final CAP LS parsing, no-data analytics ranges, zero-sample protocol trend summaries, the structured warning emitted for an unknown TLS version fallback, and early-data result analysis across confirmed, unknown-size, protected, and inconclusive replay outcomes. A local TLS 1.3 fixture also verifies that support for TLS 1.3 does not imply early-data acceptance or an estimated early-data size. The full public result remains non-vulnerable when the extension is absent, and malformed DNS names are rejected before opening a probe connection. Vulnerability-trend tests also reject invalid time windows before querying storage. Certificate key-strength tests cover EC rejection below 224 bits, advisory suppression at 224 bits, and missing public-key size; `src/certificates/validator/key_strength.rs` now has 100% line coverage. DNS cache tests verify lookup- and capacity-triggered cleanup of expired entries. ASN/CIDR tests cover valid and empty RIPEstat prefix results, mixed local input expansion, ASN prefix casing, and lazy iteration of large networks, IPv6 single-address networks, and invalid CIDR-like hostname input. Parsed host/port/day inputs also cover valid URL forms; `src/application/parsed_input.rs` now has 100% line coverage. Hostname validation tests cover CN and SAN wildcard boundaries, malformed subjects, and missing CN values; `src/certificates/validator/hostname_match.rs` now has 100% line coverage. Trend analyses now reject persisted history rows without scan IDs instead of silently omitting samples. The ChangeTracker history API now has integration coverage for scan-pair comparison, the single-scan empty outcome, and missing scan IDs. Rating-change tests verify component and overall score direction, rationale changes, and added or removed categories. Internal rating tests verify missing scan IDs return errors and empty rating queries produce no events. The default policy adapter is fully covered, including invalid-input mapping before any network call. Vulnerability change tracking uses enumerated in-range candidate indexes directly; `src/db/analytics/change_tracker/vulnerabilities.rs` now has 100% line coverage. DNS cache tests verify lookup- and capacity-triggered cleanup of expired entries. ASN/CIDR tests cover valid and empty RIPEstat prefix results, mixed local input expansion, ASN prefix casing, and lazy iteration of large networks, IPv6 single-address networks, and invalid CIDR-like hostname input. Parsed host/port/day inputs also cover valid URL forms; `src/application/parsed_input.rs` now has 100% line coverage. IPv6 target display formatting is tested alongside DNS hostname display. JSON file writers are tested for destination-write failures and error propagation; scan-diff tests reject schema-invalid result files and verify the command name. Report formatting tests also cover all severity labels, optional old/new values, empty reports, and deterministic ordering. The scan repository test fixtures use direct SQLx pools to avoid impossible enum-unwrapping branches; a subprocess test verifies the PostgreSQL integration test skips cleanly without its URL, and SQLite and PostgreSQL repository paths pass. The `scan.phase` test runs its orchestrator future under an explicit parent span with propagated dispatch and verifies structured error outcome, duration, and secret redaction. The OTLP integration test pins `OTEL_RESOURCE_ATTRIBUTES` and asserts the exported `service.name` fallback. Scan command tests cover baseline absence, unchanged output, missing files, target mismatches, and rejection before scanning when no target is supplied; threshold tests verify confirmed findings change only successful exits. `src/commands/scan.rs`, `src/commands/scan_diff.rs`, `src/db/analytics/cipher_trend.rs`, `src/db/analytics/protocol_trend.rs`, `src/db/analytics/vulnerability_trend.rs`, and `src/protocols/renegotiation/record.rs` now have 100% line coverage. The CI line-coverage floor is 89.62%. Vulnerability change-event integration tests verify that previous and current values preserve description, CVE, and component metadata. Anycast invalid-hostname failures are tested through the public scan entry point. MX terminal summaries are tested for certificate validity and confirmed-only vulnerability counts. A loopback DNS fixture verifies that custom MX resolver answers are sorted by priority without external network access. API TLS configuration tests cover explicit provider selection, mTLS CA parsing, missing and malformed CA files, certificate/key mismatch rejection, and filesystem errors for non-UTF-8 configuration paths. IMAP and POP3 STARTTLS probe tests exercise missing and invalid greetings, missing or unsupported capability responses, truncated POP3 capability replies, missing upgrade responses, and successful negotiation without the injected login command. `src/vulnerabilities/starttls_injection/imap_probe.rs` and `src/vulnerabilities/starttls_injection/pop3_probe.rs` now have 100% line coverage. The vulnerability scan phase is also covered end to end for the no-network outcome where selected checks are explicitly disabled. PQC readiness tests also cover full and hybrid scores, PQC certificate signatures, and the legacy TLS recommendation; `src/pqc/readiness.rs` now has 100% line coverage. STARTTLS response tests also reject invalid UTF-8 input before protocol parsing. Certificate-phase tests also parse a generated PEM chain through the production certificate parser. X.509 signature tests cover valid self-signatures, mismatched issuers, malformed DER, and trailing bytes; `src/certificates/signature_verify.rs` now has 100% line coverage. Target parser tests cover missing IPv6 brackets, invalid bracket suffixes and ports, ambiguous unbracketed IPv6, malformed IPv6, bracketed IPv6 without a port, and invalid suffixes after a bracketed address. A raw TCP WebSocket test verifies that the server waits one second before closing when a peer does not complete the close handshake. A Ticketbleed integration test uses a loopback server to exercise initial and resumed ClientHello handling through the public library build. A local TLS 1.3 server exercises successful client simulation and verifies negotiated protocol, cipher, forward secrecy, duration, and certificate metadata. Lucky13 builder tests verify SMTP STARTTLS configuration, hostname/server mode, and selection of all target IP addresses; task-cancellation coverage verifies blocking-task join failures map to scanner errors, and `src/vulnerabilities/lucky13.rs` now has 100% line coverage. The closed-handshake fixture now awaits an accepted probe connection and fails on listener errors. A target with no resolved IP addresses also exercises the Lucky13 missing-probe-address error. Anycast summary tests assert rendered failed and successful IP outcomes, certificate status, protocol counts, confidence, reasons, and unique-certificate details. A fail-on-write fixture verifies errors propagate from every summary output step. WebSocket coverage also verifies periodic server pings when no progress events arrive. A global progress subscriber also recovers from a lagged broadcast and delivers the latest event. A loopback TLS 1.2 server also verifies that a successful AES128-SHA CBC handshake is classified as supported. A local TLS handshake-failure alert is classified as definitive CBC non-support. Change-tracker tests cover empty and one-scan history results and pair identical vulnerability records deterministically across scans without emitting false changes. Scan comparison tests assert unchanged, new, and resolved vulnerability categories, including duplicate records without false diffs. Scan-drift tests also verify target mismatch rejection and protocol, cipher, finding, certificate, rating, and terminal summary changes. Job storage extracts filename-stem validation so Unix tests can verify non-UTF-8 rejection on macOS as well as Linux. IDS-friendly limiter tests cover expired-window reset, rate-limit waits, fixed zero delay, and all delay bounds; `src/utils/ids_friendly.rs` now has 100% line coverage. Debian weak-key tests also assert the typed diagnostic returned for a certificate without a public key. Credential route tests exercise identifiers over the 128-byte limit, internal store-error mapping, audit-event flushing, actor/resource permissions, tenant scope, and ensure filesystem details stay out of API errors. Rotation tests also cover missing-credential errors with and without a new expiry. Stats route tests also verify tenant-scoped database failures map to an internal API error. Failed API example cleanup is asserted as structured JSON with a stable event name, error code, outcome, and no local path. Fallback SCSV ClientHello tests verify explicit SNI encoding and its omission for IP-literal targets; `src/protocols/fallback_scsv/client_hello.rs` now has 100% line coverage; impossible range-update branches were removed after proving the offsets are reserved before writing and hostname lengths are bounded. Vulnerability terminal-output tests now exercise all five severity counts, confirmed and potential findings, inline and hidden inconclusive results, empty summaries, and both hint-selection paths. `src/output/scanner_formatter/vulnerabilities.rs` now has 100% line coverage, including the potential-only summary path. JA3 tests cover empty fingerprint components, all known TLS versions and named groups, unknown group fallback, and the common-signature database. `src/fingerprint/ja3.rs` now has 100% line coverage, including file loading, JSON type errors, and both database defaults. CRL URL tests reject credentials and non-HTTP schemes and cover empty certificate DER without network access. Revocation HTTP URL validation tests cover malformed inputs, local/private hosts, empty and private DNS answers, safe client construction for public IPv4/IPv6 results, and raw authority parsing; `src/certificates/revocation/http.rs` now has 95.18% line coverage (237/249). OCSP loopback responder tests cover timeout, connection failure, unsuccessful HTTP status, oversized body, and malformed DER handling without contacting external hosts. CRL loopback tests cover rejected HTTP status, malformed and oversized bodies, valid DER reaching issuer validation, and invalid signature rejection. Compliance CSV responses now use an infallible internal string builder while retaining the public fallible `Reporter::to_csv` API, removing an unreachable route error mapping. Anycast command tests cover missing targets, absent JSON destinations, compact and pretty exports, and confirmed-finding `--fail-on` thresholds; `src/commands/anycast_scan.rs` now has 100% line coverage (179/179). Vulnerability policy tests cover exact and underscore-boundary prohibited-name matching, empty values, partial-name rejection, and structured DEBUG events for non-gating Info/Low findings.   Compliance CSV responses now use an infallible internal string builder while retaining the public fallible `Reporter::to_csv` API, removing an unreachable route error mapping. `src/scanner/diff.rs` now has 100% line coverage (414/414), including rendering a security drift report when the rating is unchanged. NPN ServerHello tests verify record/handshake bounds and the 100-protocol parser limit. Loopback NPN tests also cover peer EOF before a record header, oversized record lengths, and malformed ServerHello responses as inconclusive outcomes; `src/protocols/npn.rs` now has 100% line coverage (463/463). Its ClientHello builder patches reserved length fields directly, and local fixtures fail explicitly when accepting or writing fails.

Cipher strength trend analysis reports a database error for persisted scan history rows without an ID instead of silently omitting them.

Scan-history SQLite tests verify that failures in both count queries and page queries retain diagnostic context for owner-scoped and unscoped requests.

Additional SQLite boundary fixtures verify malformed stored types are reported against the correct scan-history field before invalid rows reach API consumers.

The PostgreSQL scan-history fixture also covers oversized limits and both count/page query failures with and without owner scope; these paths require the PostgreSQL-backed CI job.

Scan-history numeric normalization now uses validated casts after range checks; boundary tests cover the largest accepted scan ID and duration and both score limits without retaining unreachable conversion-error branches.

Change-tracker integration coverage now exercises empty and single-scan history, multi-scan protocol additions/removals and preference transitions, plus missing-scan errors through the public history comparison path.
Cipher-change classification tests cover strength upgrades and regressions, key-size increases, decreases and unknown transitions, forward-secrecy changes, metadata changes, normalized protocol identity, and optional detail formatting; an impossible empty-set match arm was removed from the comparison loop.
The latest local macOS all-workspace/all-target LLVM run used an isolated PostgreSQL 19.0 database, passed 4,714 tests (63 ignored), and measured 92.656920811% line coverage (118,271/127,644). The Python SDK coverage command passed 110 tests on Python 3.15.2 with 100% statement coverage (3,574/3,574). `src/db/analytics/change_tracker/ciphers.rs` now has 100% line coverage (258/258).

Certificate inventory tests also run the list and detail queries against SQLite, covering hostname, expiry, principal and tenant filters, ordering, pagination, normalized fingerprints, aggregated hostnames, missing records, and owner isolation.
They also assert count, list, detail, row-decoding, and out-of-range pagination failures retain their database error context.
Query-builder unit tests exercise all four inventory sort orders, both database dialects for tenantless owner scope, and ignore tenant filters when no principal is supplied.
The service facade tests execute all three repository delegations and preserve their database errors.

ALPN result aggregation tests cover negotiated HTTP/2, HTTP/1.1 and HTTP/3, unsupported protocols, inconclusive probes, and partial success. `src/protocols/alpn.rs` measured 87.42% local line coverage (528/604).

ASN expansion tests use a loopback RIPEstat fixture to cover valid IPv4/IPv6 prefixes, HTTP errors, transport errors, malformed JSON, missing fields, and invalid prefixes; `src/input/asn_cidr.rs` now has 93.01% line coverage (479/515).

HSTS preload checks use a loopback API fixture to cover validation, successful status conversion, caching, HTTP failures, malformed JSON, request errors, the unknown-status fallback, cache expiration and pruning, rate limiting, and structured success/cache/failure events; `src/http/hsts_preload.rs` now has 95.66% line coverage (595/622).

Linux CI run 46845537563 (commit `ce582e71`) measured `src/policy/evaluator.rs` at 99.86% (703/704). Follow-up tests cover a present rating without a grade threshold, propagate invalid framework-rule errors through the existing `ComplianceFrameworkSource` interface, and accept a passing framework with `require_all`; focused local LLVM coverage now reports 100% (722/722) for this file.

Rating formatting tests also cover an absent grade, a present rationale, and an absent overall score; the focused Rust 1.100.1 LLVM run measured `src/db/analytics/change_tracker/ratings.rs` at 98.43% (250/254).

SQLite scan-repository tests cover latest and time-bounded reads, rating updates, single-scan deletion, and retention deletion of expired history.

Additional change-tracker tests preserve contextual SQLite failures for scan, leaf-certificate, and every scan data-source query; they also verify deterministic ordering when event descriptions and severities tie.

Protocol diff sets are derived from the same identity maps used to resolve display names, so their lookups now use direct map access instead of untestable `filter_map` fallbacks; existing tests cover added, removed, unchanged, normalized, and preferred protocol outcomes.

The protocol comparator uses the database-pool abstraction for its SQLite error fixture, and a subprocess test verifies that the optional PostgreSQL integration test skips cleanly when its URL is absent.

Both public protocol parsers now test the documented separator normalization with mixed whitespace, hyphens, and underscores, keeping the duplicate crate and application parser behavior aligned.

Adaptive-controller tests also cover the non-retryable error transition and the minimum concurrency clamp when configured with zero workers.

Scan comparison integration tests cover the zero/one/two-scan `compare_latest` boundary, selection and ordering of the latest pair, empty comparison results, missing scan records, and out-of-range stored ports using in-memory SQLite.

Comparator fixtures also verify missing scan IDs on both history rows are rejected before either record reaches the comparison query.

The monitor's default certificate client is exercised against a loopback peer that closes during TLS setup, covering its production fetch adapter without external network access.

The webhook retry integration test exercises the production URL validation and pinned HTTP client before verifying signed delivery, retry count, and redacted structured success logging against a local loopback server. Dedicated policy tests also reject empty, private, and mixed loopback/public DNS answers. Additional URL tests reject malformed URLs and hostnames before DNS lookup.
Microsoft Teams alert tests cover adaptive-card variants, severity colors, optional certificate details, and successful or failed delivery through a local HTTP webhook.
`src/monitor/alerts/teams.rs` measured 99.69% (321/322 focused LCOV lines); one helper-block closing line remains unmapped as covered.

CI artifact upload and release download use the Node 24-compatible, SHA-pinned `upload-artifact` 7.0.2 and `download-artifact` 8.0.2 actions.

The differential TLS lab pins each OpenSSL probe to the fixture's expected protocol; TLS 1.0/1.1 probes lower the client cipher security level because current OpenSSL defaults no longer negotiate those legacy protocols.
Scheduled CI uses the latest Kani release (0.68.0) and fuzzes `parsed_input` and `framework_loader` for 120 seconds each. Kani 0.68.0 currently hits an upstream codegen ICE in this crate. Kani 0.67.0 is not a workaround: its bundled Rust 1.93 compiler is below the project's Rust 1.100 MSRV. The formal-verification job remains an open upstream compatibility issue; retry the latest Kani release after the ICE is fixed.

`cargo deny` temporarily ignores the maintenance-only `RUSTSEC-2026-0543`
advisory for `chrono`, which has no safe upgrade and remains required by SQLx
and the date/time API models. Reassess the exception by 2027-06-30; it does not
ignore vulnerability advisories, and `cargo audit` still reports the maintenance
warning.

SQLx is pinned to 0.9.1, which removes vulnerable `rsa` 0.9 from the dependency
lockfile; its optional MySQL driver uses patched `rsa` 0.10. SQLx 0.9.1 accepts
the current `libsqlite3-sys` 0.39 dependency directly, so the former vendored
SQLite driver and RSA advisory exception are no longer needed.

Criterion benchmarks live in `benches/`, and `cargo-fuzz` targets plus seed corpora live in `fuzz/`.

Run the manual API and logging soak with:

```bash
cargo test --test api_rate_limit_tests api_logging_load_soak_accounts_for_requests_and_events -- --ignored --nocapture
```

It exercises the local authenticated `/health` route, request metrics and JSON
logging for 30 seconds with eight concurrent producers, and fails if any log
events are dropped. This synthetic local-file test checks capture under its
fixed workload; its throughput and latency do not establish a production SLO.

---

## Output Formats

```
Terminal, JSON, CSV, HTML, XML, SARIF 2.1.0, JUnit XML
```

The XML report carries protocols, the accepted cipher suites per protocol
(`<ciphers>`, same field names as the JSON `ciphers` object), vulnerabilities,
certificate (with `<validation>`: hostname match, trust chain, expiry, every
validation issue and the per-platform trust result, as in the JSON
`certificate_chain.validation`), rating
(grade, score, component scores and the warnings that explain a capped or
failed grade, which the CSV and HTML reports also list), CDN/load-balancer
detection and, when measured (`--show-groups`,
`--pq-readiness`, `--full`), `<key_exchange_groups>` and `<pqc_readiness>`
sections whose element names and values mirror the JSON fields (unknown values
are omitted). The same JSON-named sections carry, when collected, the HTTP
header grade and analysis (`<http_headers>`, without the raw response headers),
`<client_simulations>`, the JA3/JA3S/JARM `<fingerprints>` (without the raw
hello bytes), `<alpn_result>`, `<intolerance>`, `<signature_algorithms>` and
`<client_cas>`. The CSV protocol rows and the HTML protocol table also carry
the per-protocol features the terminal prints under "Protocol Features"
(heartbeat extension, secure renegotiation, session ID caching, session
tickets; "N/A" where the protocol was not offered or lacks the feature).
The HTML and CSV reports carry the same data as tables when it
was measured (HTML also shows the HTTP security headers with the HSTS policy
and the client simulations, which CSV already listed; both name the error
of each client that failed to connect): a Cipher Suites table (protocol, IANA and OpenSSL name, hex
code, key exchange, authentication, encryption, bits, strength, forward
secrecy, AEAD) with a Cipher Order table (accepted suites, whether the server
enforces its order, preferred cipher), Certificate Issues (severity, issue,
description: self-signed, expiring, weak key, ...) and Platform Trust (trusted
or not per trust store, with the trust anchor or the reason), a Key Exchange Groups table (group, type, post-quantum,
supported), a Post-Quantum Readiness table (score, level, HNDL risk, PQ-safe
groups, negotiated group, ClientHello tolerance verdict) followed by the
recommendations, the ClientHello probes per address, the ML-DSA chain
projection (current -> projected bytes, per certificate, size thresholds) and
DNSSEC, plus the sibling hosts from `--discover-hosts`, then TLS Fingerprints
(JA3, JA3S and JARM hashes, strings, database matches, JARM probes answered and failed),
ALPN, TLS Intolerance (per check: Tolerant, Intolerant or Inconclusive),
Signature Algorithms and Client Certificate CAs. A probe that completed nothing
reads "Inconclusive", never as a negative answer. In CSV each table is a
`=== TITLE ===` section; cells are escaped like the rest of the CSV
(commas become `;`, line breaks and tabs spaces, double quotes `'` so a cell
never opens a quoted field, and formula prefixes are neutralised). Sections that were not
measured are left out.

Exit codes are stable for automation: `0` success, `1` operational/partial-scan
failure (including any alert channel that fails `--test-alert`), `2`
confirmed finding at the `--fail-on` threshold, and `3` failed
policy (with `--enforce`) or mapped compliance checks; a failing policy
without `--enforce` is reported but does not change the exit code. `4`
reports drift from `diff` or a baseline.
When several apply, the run exits with the first in the order `1`, `3`, `2`,
`4`: a target, address or phase that failed (`1`) outranks a `--fail-on`
finding, so a default scan of a host with one address that cannot be scanned,
a mass scan (`--file`, `--asn`, `--cidr`) or `--scan-all-ips` run
with one unreachable target and a confirmed finding on another exits `1`, the
same as a single-target scan; the finding stays in the report and in
SARIF/JUnit, and an incomplete run cannot prove that the other targets are clean.
A phase fails when it could not complete (the scan warning
`<phase> could not complete: <error>`, e.g. a certificate that could not be
fetched), on the target, on one of its addresses or on one MX host; the run
then exits `1` too, and the requested reports (`--json`, `--sarif`, `--junit`,
`--csv`, `--html`, `--xml`) are written even when the failed phases gathered
nothing else, so a CI job still gets the SARIF `executionSuccessful: false`
and the JUnit error. A server that goes down mid-scan is such a failure: when
the protocol, ALPN, client simulation, client CA, intolerance or vulnerability probes come back
inconclusive and the target no longer answers the reachability probe's
ClientHello, the phase reports `the target stopped answering during the
scan`; inconclusive results from a server that still answers stay verdicts.
That recheck is paced like every other connection to the backend (a refused
connect after the backend took connections is retried after the cooldown), and a
backend that blocks this client gets no recheck: the block is reported on its
own (see the backend throttling section), not as a server that went down.
A broad vulnerability scan (`-U`, `--full`) does not wait for the end to find
out: once two of its tests end inconclusive it rechecks the target, and when
the target no longer answers the remaining tests are stopped instead of each
waiting out its own timeouts, as testssl.sh gives up after repeated failed
connections (against a local tarpit that accepts connections and never
answers, the phase failed after about 1 minute instead of 6, and 1.5 instead
of 21 with `--max-concurrent-vuln-tests 1`). Individually selected checks
(`--heartbleed --robot ...`), which run one at a time, are rechecked the same
way (ten selected checks against the tarpit: 42 seconds instead of 8.4
minutes). The JARM fingerprint's ten probes, which also run in turn, recheck
the same way, and a JA3S capture that gets no ServerHello rechecks before JARM
starts, so the fingerprint phase fails as soon as the target is found gone
(`--jarm` against the tarpit: 30 seconds instead of 50, exit 1 instead of a
silent all-zero JARM hash). The client simulations, intolerance checks and
ALPN probes recheck the same way between their probes; the results gathered
before the target was found gone are kept, and the checks not run read
inconclusive (`-c` against the tarpit: 43 seconds instead of 70). The cipher
enumeration rechecks once two batches had probes that got no answer, and a
protocol left without any answered probe is rechecked at the end of the phase;
a target found gone fails the phase and its remaining probes count as failed
(a default scan of a tarpit that goes silent during the cipher enumeration:
2 minutes instead of 7). A recheck that gets no answer while other
tests hold connections stops those tests and checks again on its own, since a
server that serves one connection at a time cannot answer it meanwhile; if
the server answers then, the stopped tests start again. A target that still
answers is rechecked again only after twice as many further inconclusive
tests. A server that serves one connection at a time and takes long per
handshake is slow, not gone: closing a probe that gave up does not take it off
such a server's queue, so a recheck on its own also waits for the connections
the scan opened since the last answered handshake, at the server's quiet
handshake time each (the gate's reply time at that address, measured twice
when the first reply took 1 s or more, plus a quarter, at most 5 minutes more); a tarpit that answered fast before going silent gets no extra wait.
Once a recheck is answered only after such a wait, or a protocol probe
unanswered beside the others is answered alone, every later connection to the
backend starts one quiet handshake apart, and the probes left unanswered before
(protocols, cipher suites, a vulnerability test) run once more; a protocol left
inconclusive beside answered ones is always probed again on its own, the cipher
enumeration probes no more suites at once than its timeout covers at that
handshake time, and the scan warns `The server served one connection at a time
(about N ms per handshake)`.
A server that serves one connection at a time but answers each handshake
quickly (OpenSSL `s_server`) holds every other connection while a test waits on
its own one, so a broad scan's tests can time out behind each other and the
server still answer every recheck once they are done. When a broad scan's
round of tests ends with some inconclusive, the scan sends one handshake while
it holds another connection open without a ClientHello: a server that answers
it only once that connection closes serves one connection at a time, is paced
as above, and the inconclusive tests run once more, one at a time. Against a
single-threaded OpenSSL 1.0.2 `s_server`, `--full` used to leave Zombie
POODLE, GOLDENDOODLE, OpenSSL 0-Length and the NULL cipher check inconclusive
("CBC family discovery did not complete"); they now settle. The check costs
two connections and runs only when a test is left inconclusive. Each address is judged by its own handshake
time, so a multi-IP host whose IPv6 path is slower than its IPv4 one is not
taken for a server that serves one connection at a time. Against a local server taking 2 s per handshake,
one connection at a time: the default scan used to report TLS 1.2 and 1.3
inconclusive with no cipher list (exit 0, 2 minutes); it now finds both with
their suites (about 15 minutes, as each handshake costs 2 s); `-U
--max-concurrent-vuln-tests 1` used to end with the target "stopped
answering" and 25 of 27 checks not run (exit 1 after 3.5 minutes), and `-U`
now settles all 27 with or without the flag (exit 0, about 21 minutes).
The tests a recheck skipped are listed with status `not_executed` ("Not
Executed" in the terminal, HTML and XML, `not_executed` in CSV, a skipped JUnit test case, a
SARIF note with `properties.status` `not_executed`) and `Not run: the target
stopped answering during the scan`, never as a test error; they keep
`inconclusive: true` for consumers of the legacy flags, a `--policy` counts
them under `vulnerabilities.inconclusive`, and the terminal summary counts
them apart (`Vulnerabilities: 6 checks performed, 21 not executed`), as the
`--mx` and mass-scan summaries' `Vulns:` cell does (`0 (1 potential, 2
inconclusive, 21 not run)`). A test
that ran and failed stays `inconclusive` (`Test error: ...`). A multi-IP or
`--mx` result is `not_executed` only when no backend ran the test; an address
or MX host whose vulnerability phase did not run (its target stopped answering
in an earlier phase) counts every check another backend ran as not executed,
so the merged verdict is inconclusive, not the other backend's negative. Checks that were not part of the scan
(turned off with `--no-heartbleed`, `--no-compression`, `--no-fallback` or
`--no-renegotiation`, and STARTTLS injection on a direct-TLS target) are not
listed.
Once any phase has found the target gone, the scan opens no further
connection to it: each later phase is reported as `<phase> could not complete:
Not run: the target stopped answering during the scan` instead of waiting out
its own timeouts (a default scan of a local tarpit that went silent after the
cipher phase now ends after 2.4 minutes instead of 6.5).
The HTTP header request a default scan sends to every
direct-TLS port is the exception: on a service that does not serve HTTP
(IMAPS, LDAPS) or that no browser can open it stays a warning, as testssl.sh
skips its HTTP checks there, unless the header analysis was asked for with
`--headers`, `--assume-http` or `--hsts-preload`.
A backend that blocks this client during the scan (it keeps turning sessions
away after a cooldown and its rate window) also leaves the scan incomplete
once its block turned a probe away: the failed phase is `Probes while the
server blocked this client`, so the run exits `1`, SARIF and JUnit report an
error and an API job says `incomplete: true`. A block lifted before any probe
was turned away stays a warning.
Mass scans (`--file`, `--asn`, `--cidr`) and `--scan-all-ips` do not evaluate
`--compliance` or `--policy` or `--store` results, so those flags are refused
there instead of exiting `0` without a verdict.
`--fail-on` counts confirmed vulnerabilities and the configuration findings
SARIF and JUnit report: certificate issues (with the severity the terminal and
JSON show, rule IDs `CR-CERT-<ISSUE>-001`, e.g. `CR-CERT-EXPIRED-001`,
`CR-CERT-SELF-SIGNED-001`, `CR-CERT-REVOKED-001`, and
`CR-CERT-DEBIAN-WEAK-KEY-001` (critical) for a Debian weak leaf key; on a multi-IP target also
the issues of every other certificate a backend serves, prefixed
`Backend <ip>:`; with `--mx` those of every MX host, prefixed `MX <host>:` or
`MX <host> (<ip>):`), deprecated protocols any host or backend
offers (`CR-TLS-PROTOCOL-SSLV2-001` critical, `-SSLV3-` high, `-TLS10-`
and `-TLS11-` low), weak suites (`CR-TLS-CIPHER-NULL-001`, `-ANONYMOUS-` and
`-EXPORT-` critical, `-LOW-` (DES, RC2, RC4) high, `-3DES-IDEA-` medium), with
testssl.sh's protocol and cipher-list severities, and a measured DH group
below 2048 bits (`CR-TLS-WEAK-DH-001`, category `key_exchange`: critical
below 1024 bits, the size SSL Labs grades F, medium otherwise, the B cap;
testssl.sh rates a 1024-bit group medium). With `--mx` they also cover
the mail transport failures that make senders refuse an MX host, both high: a
DANE TLSA mismatch, an unverifiable DANE-TA anchor or a DNSSEC-bogus TLSA, MX
or address answer (`CR-MAIL-DANE-FAILURE-001`, RFC 7672 section 2.2), and an
MX an MTA-STS `enforce` policy does not list or whose certificate is invalid
(`CR-MAIL-MTA-STS-ENFORCE-001`, RFC 8461 section 5.1). SARIF gives each one a
result (`error` for critical/high, `warning` for medium/low, `note` for info,
`properties.category` = `certificate`, `protocol`, `cipher`, `key_exchange` or `mail`). Every SARIF
rule is tagged `security` and carries GitHub code scanning's
`properties.security-severity` score (critical `9.5`, high `8.0`, medium `5.5`,
low `2.0`; info rules have none), so GitHub ranks alerts as
Critical/High/Medium/Low. JUnit gives each one a failed test case. A
confirmed BEAST (TLS 1.0/SSL 3.0 with CBC suites) is low "likely mitigated"
when the server also offers TLS 1.1 or 1.2 and medium otherwise, as in
testssl.sh 3.2 `run_beast`, so `--fail-on medium` passes a server whose
TLS 1.0 CBC suites sit beside TLS 1.2. A scan that selects no vulnerability check with `--fail-on` runs a
full scan (as `--compliance` and `--policy` do); it cannot be combined with
`--profile safe`.
Drift covers protocols, cipher suites, findings, the rating and the
certificate: a new leaf fingerprint, and also, for the same leaf, a change in
validation (valid, trusted chain, hostname match, expiry, signature, trusted
CA, issue types), the rest of the chain (e.g. a new intermediate), revocation
status or per-platform trust (`certificate_changes` in `diff --json`).
A multi-IP scan's representative chain is the one most addresses serve, so each
address in `scanned_ips` is compared too (`endpoint_certificate_changes`):
an address whose leaf was replaced on its own, or whose certificate changed in
another way the representative chain did not (e.g. one backend's chain became
untrusted), is drift, by the rule `--compare` applies to stored endpoints. A
renewal or breakage on every address is reported once, an address the
earlier scan did not reach only when it serves a leaf that scan saw nowhere,
and an address one scan could not scan is not compared. A representative
chain that only moved to another chain the target already served (one
backend not reached, a tie between chains, a dual-certificate server whose
default certificate switched key type) is no certificate change
(`representative_chain_switched: true`; `--compare` and `--changes` treat it
the same way): it is compared with that chain as the earlier scan saw it, and
every endpoint is compared on its own. The chains a
dual-certificate server serves for its other key types are compared the same
way, named as the database names them (`RSA`, or `<address> RSA` for an
address of a multi-IP scan); a chain the server began serving ("RSA
certificate chain now served: <fingerprint>") or stopped serving
(`current_fingerprint` null, "RSA certificate chain no longer served (was
<fingerprint>)") beside an address both scans reached is drift too, unless its
leaf only moved between that address's default chain and its other key types'
(the server's default certificate switched).
The aggregate protocols, suites and rating are worst-case (a deprecated
protocol or a suite counts when any address offers it, TLS 1.2/1.3 only when
every address does, the grade is the worst address's), so a backend that drops
a suite another backend still offers, loses TLS 1.3 while another backend
already lacks it, or changes grade without being the worst does not change
them. Each address both scans reached is therefore compared on its own
(`endpoint_changes`: protocols, suites and grade, shown as `Protocols removed
on <address>: ...`), and is drift; a change every such address made the way
the aggregate did is reported once, in the aggregate. A new address is left to
the aggregate, which shows whatever it adds (a protocol, a suite, a worse
grade). An address's section measured by one scan only, or its inconclusive
protocol or incomplete cipher list, is listed in `not_compared` with
` on <address>`. Stored history (`--compare`, `--changes`) applies the same
rule to the per-address rows a stored multi-IP scan keeps (see the database
section).
`cipherrun diff` also compares two `--mx` JSON results of one domain (each
validated as a `--mx` result, and each MX host's `scan_results` against the
scan result schema; a `--mx` result and a single-target scan cannot be
compared). MX hosts the domain added or removed (`mx_hosts`), MX preference
changes (`priority_changes`), each MX host both results scanned compared as two
scans are (`hosts`, its own per-address changes included; terminal lines carry
the host name) and the mail transport security verdicts (`mail_security`: MX
DNSSEC, MTA-STS status, mode, MX patterns, max_age, per-host coverage and
certificate validity, TLS-RPT publication and `rua`, per-host DANE status and
TLSA records) are drift (exit 4). An MX host one result could not scan, mail
security only one result carries, and a verdict a lookup left unsettled in
either result (indeterminate MX DNSSEC, an MTA-STS DNS error, an indeterminate
or failed DANE lookup) are listed in `not_compared` instead.
`--mx <domain> --baseline <file>` compares the run with an earlier `--mx
--json` result the same way (the file is read before any MX host is scanned,
and a single-target scan result is refused); drift exits 4 after the `1`, `3`
and `2` exits, as for a single target. `--baseline` is refused with `--file`,
`--asn`, `--cidr` and `--scan-all-ips`.
A section only one of the two scans measured (for example a `-p` baseline
against a full scan: ciphers, findings, certificate or rating; a rating that
was not assessed, grade `Unverified`, counts as unmeasured, also per address) is not drift:
it is left out of the comparison and listed under `not_compared`, as is a
protocol whose test was inconclusive in either scan (`protocols.<P>`) and a
cipher list left inconclusive or incomplete by failed probes (`ciphers.<P>`),
and a finding either scan did not settle (inconclusive or a potential exposure,
`findings.<id>`, the rule stored history applies to vulnerability checks),
so rate limiting on one run does not read as suites, protocols or findings
changed.
Revocation is compared only when both scans settled it (Good or Revoked); a
scan without `--phone-out` (NotChecked), a failed lookup (Unknown, Error) or
no revocation data on one side lists `certificate.revocation` there instead,
as `--changes` history comparisons do.

---

## Architecture

- **Scanner Engine**: Async Tokio-based probes
- **Protocols**: SSLv2 → TLS 1.3
- **Vuln Suite**: 18+ checks
- **Fingerprinting**: JA3/JA3S/JARM
- **Compliance**: 7 frameworks
- **Database**: SQL migrations + analytics

Layer boundaries are enforced by `tests/architecture_guards.rs`.

---

## Contributing

Contributions are welcome:

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

---

## Support the Project

If you find CipherRun useful, consider supporting its development:

<a href="https://buymeacoffee.com/seifreed" target="_blank">
  <img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy Me A Coffee" height="50">
</a>

---

## License

This project is licensed under **GPL-3.0-or-later** - see the [LICENSE](LICENSE) file for details.

**Attribution Required:**
- Author: **Marc Rivero** | [@seifreed](https://github.com/seifreed)
- Repository: [github.com/seifreed/cipherrun](https://github.com/seifreed/cipherrun)

---

<p align="center">
  <sub>Made with dedication for the security community</sub>
</p>

Adaptive-controller unit tests also verify extreme duration arithmetic saturates safely instead of overflowing.

CT streamer tests also verify a caught-up log source waits for its configured polling interval and does not request entries beyond the tree size.

The CT source streaming fixture also verifies `start_from_beginning` selects index zero, emits the matching structured event, and delivers the entry.

Database job cancellation now persists its status through the shared `ScanStatus` mapping, and the SQLite queue test verifies the stored value. This covers the previously missed cancellation mapping while preserving the conditional queued/running update.

At `3941f25c`, Linux CI with PostgreSQL measured 93.141620% workspace line coverage (120,488/129,360) and passed the prior 93.10% gate. The coverage gate is now 93.13%. The subsequent local macOS all-workspace run passes and measures 93.147275% (120,486/129,350); the database cancellation test exercises the persisted `cancelled` status mapping.

API TLS configuration tests also reject a PEM client CA whose DER bytes are invalid before starting the listener.

The API TLS listener has a loopback test proving it logs and rejects a malformed handshake, then accepts a trusted TLS client.

Rating-change coverage now verifies that an improved overall score produces a low-severity change. The latest local macOS LLVM run passed the all-workspace/all-target suite and measured 93.144668677% line coverage (120,464/129,330); `src/db/analytics/change_tracker/ratings.rs` measured 99.275362319% (274/276).

Runtime API configuration persistence now tests that a non-UTF-8 path fails TOML serialization before creating the destination file. The latest local macOS LLVM run passed 4,271 library tests and the workspace integration targets, measuring 93.146745013% line coverage (120,476/129,340); `src/api/config.rs` measured 97.2% (972/1,000).

Webhook tests now verify the signed event names for completed, failed, and cancelled scan outcomes. The full local workspace run passes and measures 93.151341% line coverage (120,522/129,383); executor coverage rises to 93.34% (2,789/2,988 lines).

Webhook URL validation now rejects parser-normalized non-authority and Unicode IP spellings before DNS resolution, closing an SSRF validation bypass. Regression tests also cover private IP literals. The full local macOS all-workspace/all-features/all-targets LLVM run passes at 93.154792% (120,560/129,419); `src/security/webhook.rs` measures 97.89% line coverage. CI now enforces a 93.14% workspace floor, above the 93.141620% Linux result recorded at commit `3941f25c`.

A direct presenter test exercises rendering the summary path when quiet mode is disabled. The latest full local macOS all-workspace/all-features/all-targets LLVM run passes at 93.155935% (120,568/129,426), including 4,275 main-crate unit tests (11 ignored).

POODLE response and timing probes now accumulate successful samples directly from `Result`, preserving the existing behavior of ignoring individual probe failures; a scripted backend test verifies failures produce an inconclusive verdict. The full local workspace LLVM run passes at 93.157935% (120,565/129,420), and `src/vulnerabilities/poodle/mod.rs` measures 100% line coverage (424/424).

Heartbleed TLS-record reads now use the already-bounded buffer offset directly and compute the maximum TLS record size without an unreachable overflow branch. The full local all-workspace/all-features/all-targets LLVM run passes at 93.167188% (120,563/129,405); `src/vulnerabilities/heartbleed/read_io.rs` measures 100% line coverage (116/116).

Revocation HTTP validation now uses a deterministic resolver seam for tests while production continues to use Tokio DNS lookup. Tests cover resolved public addresses and DNS failures without external network access. The full local workspace LLVM run passes at 93.175604% (120,627/129,462); `src/certificates/revocation/http.rs` measures 97.71% line coverage (299/306).

Path sanitization regression coverage now explicitly rejects backslash-prefixed absolute paths in addition to slash-prefixed paths. All five focused path validation tests pass.

SSL grade contract tests now cover display labels, serialization, ordering, ranks, colors, descriptions, and score caps for every grade. The full local workspace LLVM run passes at 93.191854% (120,717/129,536); `src/rating/grader.rs` measures 100% line coverage (219/219).

Cipher preference analyzer tests now cover client/server classification, incomplete probe results, mixed choices, and preference-order deduplication. The full local all-workspace/all-features/all-targets LLVM run passes at 93.214850% (120,895/129,695); `src/ciphers/tester/preference.rs` measures 99.26% line coverage (268/270). Its two uncovered source lines are static `tracing` event metadata/message fields and do not represent unexecuted behavior. The Linux CI workspace coverage gate is raised to 93.20%.

Certificate-phase STARTTLS flag mapping now has table-driven coverage for SMTP, POP3, IMAP, FTP, XMPP, LDAP, IRC, PostgreSQL, MySQL, NNTP, Sieve, and LMTP, plus no-protocol behavior. The full local all-workspace/all-features/all-targets LLVM run passes at 93.228609% (120,952/129,737); `src/scanner/phases/certificate_phase.rs` measures 82.83% line coverage (415/501).

Scan-request validation now exercises 14 additional invalid combinations, including conflicting IP modes, malformed proxy/resolver inputs, invalid timeouts, conflicting vulnerability modes, and unsupported STARTTLS settings, with assertions on diagnostic reasons. The full local all-workspace/all-features/all-targets LLVM run passes at 93.259440% (120,992/129,737); `src/application/scan_request/validation.rs` measures 98.79% line coverage (244/247).

PagerDuty event formatting now covers certificate changes, expiry warnings, validation failures, and optional serial/issuer/expiry details without contacting the external API. The full local all-workspace/all-features/all-targets LLVM run passes at 93.270668% (121,056/129,790); `src/monitor/alerts/pagerduty.rs` measures 96.32% line coverage (157/163). The remaining uncovered lines are the fixed-endpoint HTTP send/test-connection methods and defensive builder/object branches; they are not exercised with external credentials or network access.

Runtime API credential persistence now has a Linux CI test for write and sync failures through `/dev/full` and `/dev/null`. Linux CI run `46964851509` measured 93.290053% workspace line coverage (121,139/129,852), so the workspace gate is raised to 93.29%; the Linux coverage job exercises the device-specific failures.

Certificate inventory list serialization now has an explicit JSON encoding test. The fallback error path was removed because `serde_json::to_string` cannot fail for `String` values; the full all-workspace/all-features/all-targets run passes with 4,288 main-crate tests at 93.276780% line coverage (121,063/129,789).

Certificate persistence now also has a deterministic SQLite race fixture: a `BEFORE INSERT` trigger inserts the same fingerprint and ignores the outer insert, exercising the conflict-recovery lookup. The focused test passes, and the full all-workspace/all-features/all-targets run passes with 4,289 main-crate tests at 93.281576% line coverage (121,114/129,837). Linux CI for commit `4971343c` measured 93.276534% and passed the 93.27% floor.

WebSocket progress serialization no longer catches a serialization error that cannot occur for `ProgressMessage`'s `String`, integer, and `DateTime` fields. Existing progress-stream tests pass (10 unit tests and 5 integration tests); the full workspace run passes at 93.289531% (121,115/129,827).

Scan CLI tests cover the stored-results notice when no export is produced, `--starttls-only` target parsing without an IP override, and successful and failing `schema` subcommand routing with structured completion/error events. The failure test proves a command error produces one `cli.command.failed` event. The presenter passes the optional stored scan ID directly to the notice renderer after its presence gate, removing a redundant branch. A SQLite-backed worker test now verifies config loading, migrations, executor startup, and shutdown using an injected shutdown future, without PostgreSQL or external signals. The full local all-workspace/all-features/all-targets run passes with 4,291 main-crate tests and 18 `main_cli` integration tests at 93.330767% line coverage (121,246/129,910); `src/commands/worker.rs` measures 93.36% (239/256). Network-dependent integration suites remain ignored by their existing annotations. CI for the latest source is pending.

Worker retention validation now has a SQLite-backed test for values outside Chrono's supported range, including confirmation that migrations ran before queue setup failed. The full local all-workspace/all-features/all-targets LLVM run passes with 4,292 main-crate tests and 18 `main_cli` integration tests at 93.335539% line coverage (121,297/129,958); `src/commands/worker.rs` measures 95.39% (290/304). Network-dependent integration suites remain ignored by their existing annotations.

`ScanPresenter` no longer checks a render predicate that is defined as the union of detailed results and summary-only results; non-quiet presentation always renders one of those views. Its eight focused tests pass, and the full local workspace run passes at 93.335437% (121,295/129,956); `src/commands/scan_presenter.rs` now measures 100% line coverage (204/204).

Finding evidence tests now cover configuration-inference, timing-analysis, heuristic, protocol-negotiation, and not-applicable results, including their confidence, limitations, intrusion flag, and CVE/CWE references. The full local workspace run passes with 4,293 main-crate tests and 18 `main_cli` integration tests at 93.343384% (121,352/130,006); network-dependent integration suites remain ignored by their existing annotations.

Linux CI run `46975770940` measured 93.336052% line coverage (121,321/129,983), and its quality-gates step passed the previous 93.29% floor. The CI minimum is raised to 93.33%; the latest local full-workspace run remains at 93.343384% (121,352/130,006).

Revocation URL validation now relies on `url::Url`'s guarantees for host and default port after restricting schemes to HTTP(S), removing unreachable fallback errors. Its 13 focused tests pass; the full local workspace run passes at 93.347846% (121,355/130,003). The revocation HTTP module remains at 99.67% because the production system-DNS adapter's resolver-error branch is not exercised by deterministic tests.

Scan-request validation now also covers valid DNS SNI, ECH without mutual TLS, and XMPP-server STARTTLS host combinations. The full local `cargo llvm-cov --workspace --all-features --all-targets --locked` run passes with 4,294 main-crate unit tests and 18 CLI integration tests at 93.350153% line coverage (121,358/130,003); `src/application/scan_request/validation.rs` measures 100% (247/247). Network-dependent integration suites remain ignored by their existing annotations.

Path validation now treats a missing parent or filename after a failed canonicalization as impossible: the base has already canonicalized, and validated relative input cannot turn the joined path into a root or empty path. The redundant error branches were removed while canonicalization failures for real missing parents and symlink escapes remain covered. All five focused path tests pass; the full all-workspace/all-features/all-targets LLVM run passes with 4,294 main-crate tests at 93.360412% line coverage (121,362/129,993), and `src/security/input_validation/path.rs` measures 100% (100/100).

Linux CI run `46981771228` measured 93.349125% workspace line coverage (121,380/130,028) and its Ubuntu/PostgreSQL job completed successfully. The CI minimum is raised to 93.34%; the latest local full-workspace run measures 93.360412% (121,362/129,993).

API example configuration cleanup now closes both output handles before removing partial files after a write failure, which makes the cleanup work on platforms that do not allow unlinking open files. The focused failure-injection test verifies both config-write and token-write failures remove both partial files. The full local all-workspace/all-features/all-targets run passes with 4,295 main-crate unit tests at 93.367013% line coverage (121,421/130,047); Linux CI remains the source of evidence for any subsequent coverage-gate increase.

A regression test now covers failure to open the config destination after the bootstrap token has been created, verifying the token is removed and the pre-existing directory is preserved. The full local all-workspace/all-features/all-targets run passes with 4,296 main-crate tests (4,285 passed, 11 ignored) at 93.367574% line coverage (121,432/130,058); `src/api/config.rs` measures 97.85% (1,045/1,068). The Linux CI run for the preceding commit is still queued and has not produced a new coverage artifact.

HTML report tests now cover all modeled grade-formatting branches, optional certificate and OCSP stapling values, empty CDN/load-balancer indicators, and both supported and unsupported optional protocol statuses. The impossible `B+`/`B-` grade mappings were removed because `Grade` has no such variants. The full all-workspace/all-features/all-targets run passes with 4,297 main-crate tests (4,286 passed, 11 ignored) and 18 CLI integration tests at 93.383031% line coverage (121,510/130,120); `src/output/html.rs` measures 100% (473/473). The Linux CI run for the preceding commit remains queued without assigned jobs.

Certificate insert race tests now cover both recovery of a concurrently created row and the error path when a conflict has no surviving row; the latter is injected deterministically with a SQLite trigger and asserts the diagnostic retains the fingerprint. The full all-workspace/all-features/all-targets run passes with 4,298 main-crate tests (4,287 passed, 11 ignored) and 18 CLI integration tests at 93.389681% line coverage (121,542/130,145); `src/db/storage/certificates/insert.rs` measures 98.68% (150/152). CI for the preceding commit is still running its Linux/PostgreSQL and quality-gates jobs.

XML report coverage now includes OCSP stapling details when the response is absent and when its validity is known, including the optional validity element. The full all-workspace/all-features/all-targets run passes with 4,298 main-crate tests (4,287 passed, 11 ignored) and 18 CLI integration tests at 93.405395% line coverage (121,583/130,167); `src/output/xml.rs` measures 96.49% (549/569). Its remaining reported lines are branch-closing source locations even though the corresponding branch bodies are exercised; the line-level report therefore does not justify a full-coverage claim for that file. Linux CI coverage for this source is pending.

Policy result coverage now verifies that warning and informational findings are counted and rendered without making the policy fail. The full all-workspace/all-features/all-targets run passes with 4,299 main-crate tests (4,288 passed, 11 ignored) and 18 CLI integration tests at 93.409986% line coverage (121,617/130,197); `src/policy/mod.rs` measures 98.12% (313/319). `cargo clippy --workspace --all-features --all-targets --locked -- -D warnings` and `cargo fmt --all --check` pass. At this commit the Rust CI floor was 93.34%, pending the next Linux coverage artifact.

Cipher probe tests now exercise aggregation of supported, rejected, and inconclusive suite results, plus the no-address path that must remain inconclusive. The full all-workspace/all-features/all-targets run passes with 4,301 main-crate tests (4,290 passed, 11 ignored) and 18 CLI integration tests at 93.413891% line coverage (121,680/130,259); `src/vulnerabilities/cipher_probe.rs` measures 97.34% (402/413). Clippy and formatting checks pass. The Linux coverage run for this commit was cancelled before it produced an artifact; the 93.40% floor is based on the verified Linux artifact documented below.

Linux CI run `46993800848` measured 93.405893% Rust workspace line coverage (121,607/130,192) for commit `3004e813`, and its Ubuntu/PostgreSQL build, tests, and coverage job passed. Based on that artifact, the CI minimum is now 93.40%; that run enforced the prior 93.34% gate. The coverage run for commit `08e1c2bb` was cancelled before producing an artifact.

The CLI scan view now has direct assertions for post-processing failure state, stored-scan notices, and artifact-aware notice rendering; `src/application/scan_execution/cli_view.rs` measures 100% line coverage (415/415). The full locked all-workspace/all-features/all-targets LLVM run passes and measures 93.426365% overall (121,714/130,278); the Linux CI gate remains at 93.40% pending a successful artifact for this revision.

Scanner formatter tests now cover the empty CDN/load-balancer early return and the critical JARM signature warning. The full locked all-workspace/all-features/all-targets run passes with 4,303 main-crate tests (4,292 passed, 11 ignored) and 18 CLI integration tests at 93.429436% line coverage (121,718/130,278); `src/application/scan_execution/cli_view.rs` remains at 100% (415/415). The Linux CI gate remains at 93.40% until this revision produces a successful coverage artifact.

Fingerprint rendering tests now exercise absent optional JA3/JA3S fields, negative CDN and load-balancer states, and a CDN result without load-balancer data. `src/output/scanner_formatter/fingerprints.rs` now measures 100% line coverage (165/165). The full locked all-workspace/all-features/all-targets run passes with 4,304 main-crate tests (4,293 passed, 11 ignored) and 18 CLI integration tests at 93.441717% workspace line coverage (121,734/130,278); Clippy and formatting checks pass.

Cipher comparison coverage now checks sorted output across SSLv2, SSLv3, TLS 1.0–1.3, and QUIC in both plain and colored formats. The full locked all-workspace/all-features/all-targets run passes with 4,304 main-crate tests (4,293 passed, 11 ignored) and 18 CLI integration tests at 93.449379% workspace line coverage (121,758/130,293); `src/ciphers/parser.rs` measures 98.04% (401/409).

Cipher formatter tests now cover colorized cipher-list and detailed output, including FS and AEAD markers. The full locked all-workspace/all-features/all-targets run passes with 4,304 main-crate tests (4,293 passed, 11 ignored) and 18 CLI integration tests at 93.451317% workspace line coverage (121,768/130,301); `src/ciphers/parser.rs` measures 98.80% (412/417).

Cipher summary formatting now has regression coverage for failures writing its Forward Secrecy and AEAD fields. The full locked all-workspace/all-features/all-targets run passes with 4,305 main-crate tests (4,294 passed, 11 ignored) and 18 CLI integration tests at 93.453756% workspace line coverage (121,788/130,319); `src/ciphers/parser.rs` measures 99.31% (432/435), with its three missed line locations limited to closing braces.

Linux CI run `47008737985` measured 93.471576% Rust workspace line coverage (121,886/130,399) for commit `b41ffaaf`; its Ubuntu/PostgreSQL build, tests, and coverage steps passed. Based on this artifact, the CI minimum is raised to 93.47%. The current local full-workspace run measures 93.471491% (121,870/130,382); its coverage report passes the updated floor.

Advanced HTTP-header formatting now exercises disabled HSTS, unflagged session cookies, unsynchronized server time, hidden version details, and reverse-proxy `X-Real-IP` output. The full locked all-workspace/all-features/all-targets run passes with 4,306 main-crate tests (4,295 passed, 11 ignored) and 18 CLI integration tests at 93.465266% workspace line coverage (121,803/130,319); `src/output/scanner_formatter/http_headers/advanced.rs` measures 97.69% (127/130), with its remaining locations limited to closing braces.

PagerDuty alert delivery and connection validation now test success and API error responses against a local HTTP fixture, with no external network dependency. The full locked all-workspace/all-features/all-targets run passes with 4,308 main-crate tests (4,297 passed, 11 ignored) and 18 CLI integration tests at 93.471091% workspace line coverage (121,862/130,374); `src/monitor/alerts/pagerduty.rs` measures 98.62% (215/218), with only non-executable closing locations uncovered. Formatting and Clippy pass.

DROWN response tests now cover truncated records and the largest representable SSLv2 record. The parser drops a redundant upper-bound check already guaranteed by its 15-bit header and an unreachable optional read after validating the complete record. The full locked all-workspace/all-features/all-targets run passes with 4,308 main-crate tests (4,297 passed, 11 ignored) and 18 CLI integration tests at 93.471491% workspace line coverage (121,870/130,382); `src/vulnerabilities/drown/sslv2.rs` measures 79.81% (166/208).

STARTTLS client simulation now has a loopback regression test for server rejection during SMTP negotiation; the returned per-client result preserves the operation-specific failure. The locked all-workspace/all-features/all-targets LLVM run passes with 4,311 main-crate tests and 18 CLI integration tests at 93.502792% line coverage (122,052/130,533). The configured CI floor remains 93.47% until a successful Linux artifact validates a higher threshold.

OCSP stapling coverage now checks truncated `ServerHello` fields at seven parsing boundaries and asserts each structural error. Its file coverage rises from 78.65% to 83.70% (462/552); the full locked all-workspace/all-features/all-targets LLVM run passes at 93.519703% (122,104/130,565). `cargo fmt --all --check`, Clippy with warnings denied, and `git diff --check` pass. The 93.47% CI floor remains pending a successful Linux artifact for a revision above the current floor.

OCSP stapling tests now also cover malformed handshake headers and body lengths, successful support advertisement without a response, and short/empty CertificateStatus bodies. The full locked all-workspace/all-features/all-targets LLVM run passes at 93.529790% (122,163/130,614); `src/certificates/revocation/stapling.rs` measures 86.52% (520/601). Formatting, Clippy with warnings denied, and whitespace checks pass. The coverage gate remains 93.47% until Linux CI reports a successful artifact for these changes.

Additional OCSP parser tests verify that complete non-handshake records are skipped, partial TLS record headers are rejected, and unknown extension payload lengths stay within the declared block. The all-workspace LLVM run passes at 93.537004% (122,193/130,636); `src/certificates/revocation/stapling.rs` is now 88.44% covered (551/623). Formatting, Clippy with warnings denied, and diff checks pass. Linux CI evidence is still pending before raising the 93.47% floor.

Linux CI run `47017340024` measured 93.503271% workspace line coverage (122,076/130,558) for commit `7b774866`; its Ubuntu/PostgreSQL test and coverage job passed. The minimum CI threshold is raised to 93.50% based on that artifact. The latest local full-workspace run measures 93.537004% (122,193/130,636).

Must-Staple validation now has regression cases for a truncated DER sequence and a TLS Feature entry with the wrong ASN.1 type. The full locked all-workspace/all-features/all-targets LLVM run passes at 93.540511% (122,206/130,645); stapling coverage rises to 89.08% (563/632). Formatting, Clippy with warnings denied, and diff checks pass. The 93.50% CI floor remains supported by Linux run `47017340024` while CI for the latest source is queued.

Must-Staple checks now reject both a truncated ASN.1 sequence and non-integer feature entries. The full locked Rust workspace run passes at 93.540511% (122,206/130,645); `src/certificates/revocation/stapling.rs` measures 89.08% (563/632). The Python SDK already has a separate CI gate requiring 100% coverage across `cipherrun` and `cipherrun_client`; project coverage work remains focused on the Rust workspace.

Local Python SDK verification on Python 3.15.2 passes all 110 pytest cases with 100.00% statement coverage (3,574 statements) across `cipherrun` and `cipherrun_client`, matching the CI command and its 100% floor. The current Rust workspace measurement is 93.540511%; Rust remains the uncovered part of the project-wide goal.

The stapling parser now relies on its slice-bound and fixed-width wire-length invariants instead of redundant checked-add error branches, while retaining explicit truncation and declared-range checks. A test also confirms that certificates without the TLS Feature extension are not marked Must-Staple. All 23 stapling unit tests and the full locked workspace run pass at 93.577314% (122,197/130,584); stapling reaches 97.02% (554/571). Formatting, Clippy with warnings denied, and diff checks pass. The remaining uncovered Rust lines include an invalid-constant-OID branch, duplicate-extension parsing, a guaranteed sequence cast, and trace macro source locations.

Linux CI run `47022208146` measured 93.540981% workspace line coverage (122,230/130,670) for commit `84fbc11f`; its Ubuntu/PostgreSQL tests and coverage job passed with the previous 93.50% gate. Based on that artifact, the CI minimum is raised to 93.54%. The latest local run measures 93.577314%; the subsequent bounded-offset refactor is pending its own Linux artifact.

The revocation certificate fixture now supports several raw extensions, allowing a deterministic duplicate TLS Feature test to verify `get_extension_unique` rejects ambiguous Must-Staple data. All 24 stapling tests pass; the full Rust workspace measures 93.580349% (122,215/130,599), and stapling measures 97.59% (568/582). `cargo fmt --all --check`, Clippy with warnings denied, and `git diff --check` pass. The configured CI floor remains 93.54% pending Linux validation of this revision.

SQLite change-tracker tests now verify field-specific decode errors for malformed certificate columns and invalid JSON arrays through the production lookup path. The locked all-workspace/all-features/all-targets LLVM run passes with 4,320 main-crate tests at 93.645365% line coverage (122,387/130,692); the change-tracker module measures 95.52% (788/825). The CI floor remains 93.54% until a Linux artifact validates a higher threshold.

Additional SQLite cases cover non-text storage classes in SAN, key-usage, and extended-key-usage columns before JSON parsing. The full locked LLVM workspace run passes at 93.657995% (122,411/130,700), and `change_tracker/mod.rs` measures 97.36% (811/833). Formatting, Clippy with warnings denied, and diff checks pass; Linux CI evidence is pending before raising the 93.54% gate.

The SQLite change-tracker fixture now also exercises malformed certificate IDs through the join, invalid DER storage, and the PostgreSQL test's no-URL skip path; a fixed test-table list removes an unreachable fallback. All 4,321 main-crate tests pass in the locked all-workspace LLVM run at 93.672620% (122,417/130,686); `change_tracker/mod.rs` measures 99.88% (818/819). Linux CI evidence is pending before raising its 93.54% floor.

The change-tracker query-failure test now uses explicit fixture cases, and its PostgreSQL integration test separately verifies the no-database skip branch. The full locked LLVM run passes all 4,321 main-crate tests at 93.672620% (122,417/130,686); `change_tracker/mod.rs` measures 99.88% (818/819), with one source region still uncovered. Four zero-count locations remain in the protocol module's tracing macro expansion even though the WARN event output is verified. Linux CI coverage evidence is pending.

Key-exchange group tests now cover targets without resolved addresses and OpenSSL builds that cannot offer a requested group. The full locked Rust workspace run passes 4,323 main-crate tests at 93.693728% (122,483/130,727); `src/protocols/groups.rs` measures 89.08% (310/348). Linux CI run `47025197436` uploaded 93.580812% (122,239/130,624), so the Rust coverage floor is raised from 93.54% to 93.58%.

A loopback TLS-alert fixture now verifies the group enumerator reports protocol-level rejections as conclusive measurements. The full locked LLVM workspace run passes 4,324 main-crate tests at 93.705262% (122,529/130,760); `src/protocols/groups.rs` reaches 93.44% (356/381). The Linux-validated CI floor remains 93.58% pending an artifact for a higher gate.

A local TLS server with a generated test certificate now exercises successful P-256 negotiation through the group enumerator. All 4,325 main-crate tests pass in the locked all-workspace LLVM run at 93.713504% (122,611/130,836); `src/protocols/groups.rs` measures 95.62% (437/457). The Linux-validated CI gate remains 93.58% until a newer Linux artifact supports raising it.

DROWN response reading now has a virtual-time regression test for a partial record whose peer stalls: the buffered byte is returned at the timeout boundary. The full locked all-workspace/all-features/all-targets LLVM run passes all 4,327 main-crate tests at 93.716242% (122,668/130,893); `src/vulnerabilities/drown/read_io.rs` reaches 99.71% (338/339), with one LLVM line region still uncovered. The Linux CI floor remains 93.58% pending a successful artifact for the current source.

Session resumption tests now cover failed timestamp conversions, zero-length session validity boundaries, stored retry configuration, and a reachable quick probe against a loopback TLS server. The full locked all-workspace/all-features/all-targets LLVM run passes all 4,330 main-crate tests at 93.725466% (122,726/130,942); `src/protocols/session_resumption.rs` reaches 84.62% (473/559). The CI floor remains 93.58% pending a successful Linux artifact for the current source.

Pre-handshake parsing tests now cover ServerHello version and cipher extraction, non-handshake records, unknown handshake types, parsing only the leaf of a multi-certificate list, truncated handshake and certificate-entry headers, and malformed ServerHello session IDs. The full locked all-workspace/all-features/all-targets LLVM run passes all 4,335 main-crate tests at 93.735405% (122,829/131,038); `src/protocols/pre_handshake/parser.rs` reaches 85.30% (412/483). The CI floor remains 93.58% pending a successful Linux artifact for the current source.

A valid SAN certificate test now verifies DNS names are retained and IP SANs are omitted. The full locked all-workspace/all-features/all-targets LLVM run passes all 4,336 main-crate tests at 93.736694% (122,841/131,049); `src/protocols/pre_handshake/parser.rs` reaches 85.83% (424/494). CI continues to enforce its Linux-validated 93.58% floor; the workflow archives the detailed JSON, LCOV, and uncovered-line reports for each run.

Pre-handshake parsing now also tests short Certificate messages and confirms later Certificate handshake messages cannot replace the first leaf certificate. All 4,338 main-crate tests pass in the locked all-workspace LLVM run at 93.738508% (122,864/131,071); parser coverage reaches 86.63% (447/516). The Linux-validated CI floor remains 93.58% until this revision produces a successful coverage artifact.

Stream-ticket retention now has a mixed-state test proving issuance removes expired entries while preserving an active one. The locked all-workspace/all-features/all-targets LLVM run passes all 4,338 main-crate tests at 93.738651% (122,867/131,074); `src/api/ws/tickets.rs` measures 99.63% (271/272). At that revision, CI still enforced the previously Linux-validated 93.58% floor.

Linux CI run `47038561684` passed every job and its archived Rust coverage artifact measured 93.726664% (122,751/130,967) at commit `6de5e1b2`. The Rust workspace gate is raised to 93.72%; the current local measurement remains 93.738651%, and 100% coverage is still the project goal.

Executor finalization now has a regression test for a scan failure racing with cancellation: cancellation remains authoritative and does not increment failed-scan stats. All 4,339 main-crate tests pass in the locked all-workspace LLVM run at 93.743374% (122,906/131,109); `src/api/jobs/executor.rs` measures 93.55% (2,828/3,023). The Linux-validated CI gate is 93.72% pending validation of this newer revision.

PagerDuty event construction now uses its known JSON object directly, removing defensive object-conversion branches that cannot occur for the locally built value while preserving the existing event schema. All seven PagerDuty tests pass; the full locked workspace run measures 93.744089% (122,906/131,108), with `src/monitor/alerts/pagerduty.rs` at 99.54% (216/217). The Linux CI gate remains 93.72%.

The global WebSocket lag-recovery test now also asserts the structured `websocket.progress.lagged` event, its continuing outcome, and a positive skipped-message count. The focused test passes, and the full locked workspace LLVM run passes all 4,339 main-crate tests at 93.747474% (122,932/131,131); the CI gate remains 93.72%.

Executor shutdown now has a gated regression test for draining an active scan task that panics, including the structured join-failure event and stable diagnostic code. The focused test and full locked workspace LLVM run pass; all 4,340 main-crate tests pass at 93.749714% line coverage (122,994/131,194), and `src/api/jobs/executor.rs` measures 93.71% (2,892/3,086). CI remains at its Linux-validated 93.72% floor pending a successful artifact for this revision.

The in-memory job queue now directly tests its expired-job maintenance operation: it reports the exact removal count while preserving recent terminal and active jobs. The focused test and full locked workspace LLVM run pass; all 4,341 main-crate tests pass at 93.752858% line coverage (123,030/131,228), and `src/api/jobs/queue.rs` measures 92.23% (783/849). CI remains at its Linux-validated 93.72% floor pending a successful artifact for this revision.

The queue options constructor now has coverage for in-memory-only initialization, its structured readiness event, and a complete enqueue/dequeue cycle. The focused test and full locked workspace LLVM run pass; all 4,342 main-crate tests pass at 93.754333% line coverage (123,061/131,259), with `src/api/jobs/queue.rs` at 92.50% (814/880). CI remains at its Linux-validated 93.72% floor pending a successful artifact for this revision.

If persisting a queue claim fails, the in-memory queue now restores the job to its original position so the executor can retry it. The regression test verifies the error, queued state, and successful subsequent claim. The full locked all-workspace/all-features/all-targets LLVM run passes at 93.752332% (123,094/131,297); `src/api/jobs/queue.rs` measures 92.05% (845/918). Some network-dependent and manual soak tests remain intentionally ignored; the 93.72% Linux CI floor is still below the 100% project goal.

Queue progress also has a deterministic assertion for the successful ETA calculation from a known elapsed time, alongside existing clock-skew and out-of-range cases. The full locked all-workspace/all-features/all-targets LLVM run passes all 4,344 main-crate tests at 93.751285% line coverage (123,102/131,307); `src/api/jobs/queue.rs` measures 92.13% (855/928). Network-dependent and manual soak tests remain intentionally ignored, and CI's 93.72% floor remains pending an artifact for this revision.

The Python SDK coverage gate also passes locally on Python 3.15.2: 110 tests cover all 3,574 measured statements at 100%. Rust workspace coverage remains a separate 93.768467% measurement; both gates are enforced independently in CI.

Trend analyzer detail lookups now have SQLite-backed tests for reading vulnerability, protocol, and cipher rows and for reporting missing-table query failures through each helper's error mapping. Empty and single-point statistics inputs and a date-range overflow case are covered too. The full locked all-workspace/all-features/all-targets LLVM run passes at 93.764948% (123,104/131,290); `src/db/analytics/trend_analyzer.rs` measures 89.85% (239/266). Eleven network-dependent or manual tests remain ignored by their annotations.

Trend statistics now use the proven input-length and bounded-value invariants directly: non-empty median indexes are in range, regression denominators are finite and non-zero for two or more indexed points, and the clamped forecast fits in `u8`. This removes defensive branches that valid inputs cannot reach; the trend analyzer's 17 focused tests and full workspace run pass.

Linux CI run `47051384801` completed successfully and its archived Rust coverage artifact measured 93.752475% (123,127/131,332). The Rust workspace coverage gate is raised to 93.75%; the latest local measurement is 93.764948% (123,104/131,290). Python SDK coverage remains at 100%, and 100% Rust coverage remains the project goal.

In-memory queue pruning tests now cover aggregated storage failures both when expired jobs are removed by retention and when terminal history exceeds its cap. They assert stable event counts and confirm job IDs are absent from diagnostics; the focused test passes, with a full coverage refresh pending.

The full locked all-workspace/all-features/all-targets LLVM run now measures 93.768467% (123,133/131,316); `src/api/jobs/queue.rs` measures 92.56% (883/954). The new pruning failure paths pass, and the 93.75% CI gate is awaiting its first run on the updated workflow.

Certificate Transparency SCT parsing now tests empty and truncated list headers, inconsistent declared lengths, SCT entries extending beyond the list, trailing entry bytes, and invalid certificate DER. The locked full workspace/all-features/all-targets run passes 4,348 main-crate unit tests and measures 93.777697% Rust line coverage (123,162/131,334); `src/certificates/ct.rs` measures 84.32% (371/440). Eleven network/manual tests remain ignored by their annotations.

CT verification tests also build certificates containing one and two embedded SCTs and assert the resulting count, source, and compliance state. The latest locked full workspace/all-features/all-targets run passes 4,349 main-crate unit tests and measures 93.792285% Rust line coverage (123,244/131,401); `src/certificates/ct.rs` measures 89.35% (453/507). Eleven network/manual tests remain ignored by their annotations.

CT log lookup now accepts a private endpoint parameter so its production behavior remains on `crt.sh` while tests use a loopback HTTP server. Tests cover found, empty, non-array, and non-success responses without external network access. The latest locked full workspace/all-features/all-targets run passes 4,350 main-crate unit tests and measures 93.810042% Rust line coverage (123,333/131,471); `src/certificates/ct.rs` measures 93.93% (542/577). Eleven network/manual tests remain ignored by their annotations.

The public CT verification flow is now tested against loopback responses for found, not-found, malformed JSON, and HTTP failure outcomes, including the inconclusive result behavior. The latest locked full workspace/all-features/all-targets run passes 4,351 main-crate unit tests and measures 93.823078% Rust line coverage (123,413/131,538); `src/certificates/ct.rs` measures 96.58% (622/644). Eleven network/manual tests remain ignored by their annotations.

CT tests also cover an unwrapped SCT-list value and run lookup outcomes with DEBUG logging enabled, exercising both completion and failure diagnostics. The latest locked full workspace/all-features/all-targets run passes 4,352 main-crate unit tests and measures 93.823650% Rust line coverage (123,410/131,534); `src/certificates/ct.rs` measures 96.72% (619/640). Eleven network/manual tests remain ignored by their annotations.

CT parser validation now reads fixed-width `u16` fields directly after proving their enclosing ranges are present; unreachable conversion and overflow error paths were removed. Tests cover disabled phone-out, connection failure, and malformed JSON responses. The latest locked full workspace/all-features/all-targets run passes 4,353 main-crate unit tests and measures 93.837231% Rust line coverage (123,441/131,548); `src/certificates/ct.rs` measures 99.24% (649/654). Eleven network/manual tests remain ignored by their annotations.

CT error-path tests now verify `verify` propagates invalid certificate/SCT errors and reports a response over the 16 MiB cap as inconclusive. The latest locked full workspace/all-features/all-targets run passes 4,355 main-crate unit tests and measures 93.838708% Rust line coverage (123,503/131,612); `src/certificates/ct.rs` measures 99.30% (713/718). Its remaining uncovered regions are static `tracing` macro fields and the uninjectable default `reqwest::ClientBuilder::build` error branch. Eleven network/manual tests remain ignored by their annotations.

Vulnerability evidence generation now appends CWE references directly because the configured hint references contain no CWE URLs; this removes an unreachable duplicate-check branch. A regression test verifies the generated CWE link. The locked full workspace/all-features/all-targets LLVM run passes 4,356 main-crate unit tests and measures 93.841642% Rust line coverage (123,520/131,626); `src/vulnerabilities/mod.rs` reaches 100% (223/223). Eleven network/manual tests remain ignored by their annotations.

The Rust workspace CI coverage floor is raised from 93.75% to 93.80%; the latest full local run clears it at 93.841642%. Linux CI must confirm this new floor on the pushed revision before it is treated as platform-validated.

Webhook SSRF tests now exercise the full URL-validation flow with an injected resolver that returns a private address for a public hostname; validation rejects it without external DNS. The locked full workspace/all-features/all-targets LLVM run passes 4,357 main-crate unit tests and measures 93.841865% Rust line coverage (123,540/131,647); `src/security/webhook.rs` measures 98.93% (369/373). Remaining webhook gaps include the default DNS transport error branch, the unrepresentable `Url::host_str() == None` path after scheme validation, and an uninjectable reqwest client-builder error; these are not reported as covered. Eleven network/manual tests remain ignored by their annotations.

Certificate persistence now tests the normal insert path and verifies a repeated fingerprint returns the same database ID. The locked full workspace/all-features/all-targets LLVM run passes 4,358 main-crate unit tests and measures 93.844132% Rust line coverage (123,558/131,663); `src/db/storage/certificates/insert.rs` reaches 100% (168/168). The local 93.80% coverage gate passes. Eleven network/manual tests remain ignored by their annotations.

Credential route tests now exercise create, both rotation expiry modes, revoke, invalid identifiers and expiry, duplicate IDs, and missing credential errors. The locked full workspace/all-features/all-targets LLVM run passes 4,360 main-crate tests and measures 93.850590% Rust line coverage (123,681/131,785); `src/api/routes/credentials.rs` measures 98.87% (351/355). Four remaining uncovered regions in that file are static `tracing` macro fields; the audit event output itself is asserted. The local 93.80% gate passes; the Linux CI result for the current floor remains pending. Eleven network/manual tests remain ignored by their annotations.

Cipher formatter tests cover the no-marker list and a server-ordered summary without a preferred cipher. Comparison formatting now iterates sorted protocol-summary pairs directly, removing a redundant map lookup whose missing-key case could not occur. The locked full workspace/all-features/all-targets LLVM run passes 4,361 main-crate tests at 93.852807% line coverage (123,698/131,800); `src/ciphers/parser.rs` reaches 100% (450/450). The local 93.80% gate passes; Linux CI validation is pending. Eleven network/manual tests remain ignored by their annotations.

The PostgreSQL job-queue test now verifies idempotent enqueue and replay rejection, claiming and renewing a lease, recovering an expired lease, persisting the recovered JSON state, and preserving cancellation. It uses a temporary schema and is enabled in the PostgreSQL CI job. The locked full workspace/all-features/all-targets LLVM run passes 4,362 main-crate tests at 93.867399% line coverage (123,782/131,869); `src/api/jobs/database.rs` measures 96.05% (438/456). The local 93.80% gate passes; Linux CI validation remains pending. Eleven network/manual tests remain ignored by their annotations.

XML report tests now cover absent certificate leaves, revocation data with and without OCSP stapling details, CVE references, and optional CDN/load-balancer fields. The locked all-workspace/all-features/all-targets LLVM run passes 4,363 main-crate tests (4,352 passed, 11 ignored) and measures 93.877659% line coverage (123,865/131,943); `src/output/xml.rs` measures 98.13% (631/643). The Rust coverage gate is raised to 93.85% in CI. Linux CI validation for this revision is pending.

Compliance model tests now cover every requirement status and severity label and both populated and empty severity filters. The locked full workspace/all-features/all-targets LLVM run passes 4,364 main-crate tests (4,353 passed, 11 ignored) and measures 93.889659% line coverage (123,909/131,973); `src/compliance/mod.rs` measures 99.45% (180/181). The local 93.85% gate passes; Linux CI validation remains pending. Eleven network/manual tests remain ignored by their annotations.

Client compatibility-data tests now exercise the empty-database query contract, escaped quoted fields, trailing comments, and QUIC metadata-only classification. The locked full workspace/all-features/all-targets LLVM run passes 4,366 main-crate tests (4,355 passed, 11 ignored) and measures 93.903123% line coverage (123,954/132,002); `src/data/client_data.rs` measures 97.64% (537/550). The local 93.85% gate passes; Linux CI validation remains pending. Eleven network/manual tests remain ignored by their annotations.

HTTP security-header tests now cover HSTS grade boundaries, HPKP report-only and backup pins, cookie security grades, HTTP date handling, server banner disclosure, and reverse-proxy identification. The locked full workspace/all-features/all-targets LLVM run passes 4,372 main-crate tests (4,361 passed, 11 ignored) and measures 93.959625% Rust line coverage (124,131/132,111). The CI workspace line-coverage gate is raised to 93.90%, below the local result. Linux CI validation for this revision is pending.

Follow-up HTTP header cases exercise HSTS preload, HPKP with no pins, cookie Domain/Path/Expires fields, and both forwarded proxy headers. The locked all-workspace/all-features/all-targets run passes all 4,372 main-crate tests (4,361 passed, 11 ignored) and measures 93.964460% workspace line coverage (124,159/132,134). The workspace coverage gate is raised to 93.95%; Linux CI validation for this revision is pending. The 100% project-wide goal remains open.

PagerDuty test servers now shut down through Axum's graceful-shutdown signal and their tasks are joined after each request. The seven focused PagerDuty tests pass, and the full locked workspace/all-features/all-targets run passes 4,372 main-crate tests (4,361 passed, 11 ignored) at 93.965191% line coverage (124,175/132,150); `src/monitor/alerts/pagerduty.rs` reaches 100% (233/233). The 93.95% CI gate remains pending validation on this revision.

Cookie parsing now reads the first split segment directly because `str::split(';')` always yields at least one segment; a regression test covers an empty cookie string. The focused header tests and full locked workspace/all-features/all-targets run pass (4,361 passed, 11 ignored) at 93.965674% workspace line coverage (124,170/132,144), and `src/http/headers_advanced.rs` reaches 99.26% (538/542). The project-wide 100% goal remains open.

HTTP parser tests now also cover unknown HSTS/HPKP directives and invalid HPKP max-age values; the missing-HSTS case asserts both default flags are false. The locked full workspace/all-features/all-targets run passes 4,372 main-crate tests (4,361 passed, 11 ignored) at 93.968309% (124,181/132,152); `src/http/headers_advanced.rs` is 99.82% (549/550). LLVM still reports one line in the missing-HSTS result initializer despite assertions for both values, so it remains counted uncovered.

Client profile parser tests now cover multiline array values and empty optional fields; invalid-input assertions no longer include unreachable panic branches. The locked full workspace/all-features/all-targets run passes 4,373 main-crate tests (4,362 passed, 11 ignored) at 93.975758% line coverage (124,204/132,166); `src/data/client_data.rs` measures 99.29% (560/564). The CI line-coverage gate is raised to 93.96%, below this measurement. The project-wide 100% coverage goal remains open.

Embedded client database initialization now has a directly tested malformed-data path, including conversion of the cached load error to the application error type. The locked full workspace/all-features/all-targets run passes 4,374 main-crate tests (4,363 passed, 11 ignored) at 93.978273% line coverage (124,228/132,188); `src/data/client_data.rs` measures 99.66% (584/586). LLVM still marks the parser's empty opening-parenthesis match arm and a loop-closing source region uncovered. The 93.96% CI gate passes locally; the project-wide 100% goal remains open.

Coverage now measures production Rust source separately from inline `#[cfg(test)]` modules: tests still run, while their own test-harness lines are excluded from the denominator using Rust nightly's coverage attribute. This corrects the earlier mixed measurement, which counted ignored test bodies as uncovered product lines. The latest full workspace/all-features/all-targets nightly LLVM run passes 4,374 main-crate tests (4,363 passed, 11 ignored) and measures production-source coverage at 87.886438% (52,564/59,809 lines), 90.406076% of functions, and 85.550997% of regions. These numbers are not directly comparable to earlier mixed-coverage entries. CI now enforces an 87.80% production-source line floor; the Rust stable build, Clippy, and test jobs remain unchanged.

Anycast now has a local `localhost` integration test that exercises system DNS resolution and verifies loopback answers are rejected before scanning. The full nightly workspace/all-features/all-targets run passes 4,375 main-crate tests (4,364 passed, 11 ignored) and measures production-source coverage at 87.929910% (52,590/59,809); `src/utils/anycast/mod.rs` rises from 48.61% to 60.65% (131/216 lines). The 87.80% CI floor is cleared locally; 100% remains the goal.

Anycast scan argument construction is now isolated from network execution and covered for IPv4/IPv6 target formatting, default SNI, and caller-supplied SNI. The full nightly workspace/all-features/all-targets run passes 4,377 main-crate tests (4,366 passed, 11 ignored) at 87.939077% production-source line coverage (52,599/59,813); `src/utils/anycast/mod.rs` reaches 63.64% (140/220 lines). The 87.80% CI floor is cleared locally; 100% remains the goal.

Anycast success outcomes now have structured-log assertions, and resolved public IPv4/IPv6 addresses are tested as accepted inputs alongside the existing private-address rejection case. The full nightly workspace/all-features/all-targets run passes 4,379 main-crate tests (4,368 passed, 11 ignored) at 87.939077% production-source line coverage (52,599/59,813); `src/utils/anycast/mod.rs` reaches 64.09% (141/220 lines). The 87.80% CI floor is cleared locally; 100% remains the goal.

Per-IP scan result conversion is now a tested helper: success retains scan results and emits the completion event, while failure retains the error and emits a partial-failure event without logging the IP address. The full nightly workspace/all-features/all-targets run passes 4,380 main-crate tests (4,369 passed, 11 ignored) at 87.964093% production-source line coverage (52,621/59,821); `src/utils/anycast/mod.rs` reaches 71.49% (163/228 lines). The 87.80% CI floor is cleared locally; 100% remains the goal.

Anycast now also exercises its resolved-address scan loop against a local loopback listener that accepts and closes connections. This verifies scan completion and the single-address non-Anycast report path without external network access. The full nightly workspace/all-features/all-targets run passes 4,381 main-crate tests (4,370 passed, 11 ignored) at 87.965765% production-source line coverage (52,622/59,821); `src/utils/anycast/mod.rs` reaches 71.93% (164/228 lines). The 87.80% CI floor is cleared locally; 100% remains the goal.

OCSP parsing now has checked-in signed `good` and `revoked` responses, a response for an unlisted certificate, and a deliberately corrupted signature with issuer/leaf certificates. Tests verify fresh trusted `Good` and `Revoked` outcomes, `Unknown` when the queried certificate is absent, and `Error` for an invalid signature. A loopback HTTP test also delivers the signed DER through the validated-responder path. `src/certificates/revocation/ocsp.rs` measures 69.35% (172/248). Protocol feature detection tests all-address traversal after a failed loopback address, failed session-resumption probes in both single-IP and all-IP modes, and SSLv2 probing verifies a failed SMTP STARTTLS negotiation stays inconclusive; `probing.rs` measures 77.29% (337/436). The latest locked full workspace/all-features/all-targets run, using the same PostgreSQL test URL and single-threaded setting as CI, passes 4,430 main-crate tests (11 ignored) at 88.808622% production-source line coverage (52,985/59,662); `src/protocols/tester/feature_detection.rs` measures 96.30% (208/216) and `src/protocols/tester/probing.rs` measures 85.32% (372/436); `src/protocols/fallback_scsv/network.rs` measures 63.72% (137/215). Loopback tests cover failed RDP preamble and invalid SMTP greeting paths, both of which leave feature detection inconclusive; local UDP exchanges verify QUIC version-negotiation support and the inconclusive timeout result, and TLS 1.2/1.3 probes both remain inconclusive after STARTTLS negotiation failure. QUIC classification also covers nonzero versions, unsupported advertised versions, and truncated connection IDs. Local SCSV servers verify both reconnect failure and peer closure after the SCSV probe remain inconclusive. A TLS 1.2 protocol probe now traverses feature detection and completes against a local Rustls server, including rejected raw ClientHello attempts before its successful handshake. A signed OCSP response verifies that response parsing refuses to proceed without the issuer certificate. The TLS pre-handshake parser now checks record and handshake lengths against remaining slice bytes, removing overflow-only branches while retaining truncated-input errors; it measures 97.06% (198/204). The CI coverage floor is raised to 88.79%; the project-wide 100% goal remains open.


Client CertificateRequest parsing now reads TLS record types from the record header before advancing the cursor, preserving handshake reassembly and malformed/truncated-input errors while using remaining-slice bounds for length checks. A DER long-form length overflow regression test was added. The 28 focused `client_cas` tests pass, and the locked workspace/all-features/all-targets LLVM run passes 4,431 main-crate tests (11 ignored) at 88.857210% production-source line coverage (52,982/59,626). CI now gates at 88.84%; the project-wide 100% goal remains open.


Database queue row-count conversions now share a tested checked conversion; the negative-count boundary and both error descriptions are asserted while valid SQL `COUNT(*)` results remain unchanged. `src/api/jobs/database.rs` reaches 100% (106/106). The locked workspace/all-features/all-targets LLVM run passes 4,432 main-crate tests (11 ignored) at 88.860938% production-source line coverage (52,986/59,628). CI now gates at 88.85%; the project-wide 100% goal remains open.


Cipher preference classification now exercises its DEBUG event path under an enabled subscriber; the event name remains `cipher.preference.classified` and the message is unchanged. `src/ciphers/tester/preference.rs` reaches 100% (103/103). The locked workspace/all-features/all-targets LLVM run passes 4,433 main-crate tests (11 ignored) at 88.864292% production-source line coverage (52,988/59,628). CI now gates at 88.86%; the project-wide 100% goal remains open.


PostgreSQL scan history now rejects an out-of-range score and negative duration through the real row mapper; shared checked conversion also covers invalid scan counts while preserving the database error. `src/db/scan_history.rs` reaches 100% (308/308). The locked workspace/all-features/all-targets LLVM run passes 4,434 main-crate tests (11 ignored) at 88.871747% production-source line coverage (52,996/59,632). CI now gates at 88.87%; the project-wide 100% goal remains open.

The TLS pre-handshake parser now tests a ServerHello that ends before its compression method and verifies the specific parse error. `src/protocols/pre_handshake/parser.rs` measures 98.53% (201/204); three remaining uncovered lines belong to the unknown-handshake trace event. The locked workspace/all-features/all-targets LLVM run passes 4,435 main-crate tests (11 ignored) at 88.878455% production-source line coverage (53,000/59,632). CI continues to gate this workspace measurement at 88.87%; the project-wide 100% goal remains open.

Unknown pre-handshake messages now exercise and assert the emitted TRACE event, including its event name, handshake type, reason, and message. `src/protocols/pre_handshake/parser.rs` reaches 100% (204/204). The locked workspace/all-features/all-targets LLVM run passes 4,435 main-crate tests (11 ignored) at 88.883485% production-source line coverage (53,003/59,632). CI now gates at 88.88%; the project-wide 100% goal remains open.

Pre-handshake response slicing now has a directly tested bounds-error path, and ClientHello write failures retain their I/O cause through a test writer. Both `src/protocols/pre_handshake.rs` and `src/protocols/pre_handshake/parser.rs` reach 100% line coverage. The locked workspace/all-features/all-targets LLVM run passes 4,437 main-crate tests (11 ignored) at 88.893360% production-source line coverage (53,016/59,640). CI now gates at 88.89%; the project-wide 100% goal remains open.

Certificate Transparency lookup tests now capture and assert the structured completion and failure events for local HTTP responses. `src/certificates/ct.rs` reaches 100% line coverage (226/226). The locked workspace/all-features/all-targets LLVM run passes 4,437 main-crate tests (11 ignored) at 88.900067% production-source line coverage (53,020/59,640). CI now gates at 88.90%; the project-wide 100% goal remains open.

Generic webhook connection checks now have loopback tests for successful and non-success HTTP responses. The locked workspace/all-features/all-targets LLVM run passes 4,439 main-crate tests (11 ignored) at 88.905097% production-source line coverage (53,023/59,640); `src/monitor/alerts/webhook.rs` measures 78.05% (64/82). The 88.90% CI gate remains below the measured result; the project-wide 100% goal remains open.

Generic webhook payload formatting now covers all four alert types, and URL/header validation tests cover malformed URLs, unsupported schemes, port zero, invalid hostnames, and invalid header values. `src/monitor/alerts/webhook.rs` reaches 100% (82/82). The locked workspace/all-features/all-targets LLVM run passes 4,441 main-crate tests (11 ignored) at 88.935278% production-source line coverage (53,041/59,640). CI now gates at 88.93%; the project-wide 100% goal remains open.

Structured event fields in CVSS severity, vulnerability policy, protocol fallback, and credential audit paths now use named field values while preserving the emitted event data. `src/rating/cvss.rs`, `src/policy/rules/vulnerability.rs`, `src/protocols/model.rs`, and `src/api/routes/credentials.rs` reach 100% line coverage. The locked workspace/all-features/all-targets LLVM run passes 4,441 main-crate tests (11 ignored) at 88.965089% production-source line coverage (53,057/59,638). CI now gates at 88.96%; `src/utils/adaptive.rs` remains at 99.38% (159/160), and the project-wide 100% goal remains open.

XMPP STARTTLS readers now use the byte count guaranteed by `AsyncReadExt::read` directly instead of retaining impossible out-of-range error branches. All 17 focused XMPP tests and the locked workspace/all-features/all-targets run pass; the full run measures 88.973671% production-source line coverage (53,055/59,630). CI now gates at 88.97%; `src/starttls/xmpp.rs` has one LLVM-reported line remaining, and the project-wide 100% goal remains open.

XMPP stream parsing now also tests a start tag arriving one byte at a time, including iterations before the complete tag matches. The locked workspace/all-features/all-targets run passes 4,442 main-crate tests (11 ignored) at 88.975348% production-source line coverage (53,056/59,630); `src/starttls/xmpp.rs` measures 94.31% (116/123). CI continues to gate at 88.97%; the project-wide 100% goal remains open.

Advanced HTTP header formatting now exercises both disabled/absent and enabled/present details for HSTS, cookie flags, time skew, banners, and reverse-proxy headers. `src/output/scanner_formatter/http_headers/advanced.rs` improves to 97.69% line coverage (127/130). The locked workspace/all-features/all-targets run passes 4,442 main-crate tests (11 ignored) at 88.973671% production-source line coverage (53,055/59,630); CI remains at 88.97% and the project-wide 100% goal remains open.

Unknown numeric protocol versions now emit their structured fallback fields through named values while retaining the existing WARN event. `crates/cipherrun-protocol/src/model.rs` reaches 100% (73/73). The locked workspace/all-features/all-targets run passes 4,442 main-crate tests (11 ignored) at 88.980194% production-source line coverage (53,058/59,629); CI remains at 88.97% to leave measurement headroom, and the project-wide 100% goal remains open.

Worker startup coverage now asserts the structured WARN for local execution and the INFO startup event fields. The locked workspace/all-features/all-targets run passes 4,442 main-crate tests (11 ignored) at 88.986902% production-source line coverage (53,062/59,629); `src/commands/worker.rs` measures 91.46% (75/82). CI now gates at 88.98%; the worker task-completion path remains uncovered, so the project-wide 100% goal remains open.

IPv6 target validation now tests malformed inputs with numeric and non-numeric tails, asserts warning event fields without echoing untrusted targets, and covers the helper's missing-colon fallback. `src/security/input_validation/target.rs` reaches 100% (122/122). The locked workspace/all-features/all-targets run passes 4,443 main-crate tests (11 ignored) at 88.998273% production-source line coverage (53,067/59,627); CI remains at 88.98% and the project-wide 100% goal remains open.

CA store initialization failures now log named structured fields before the existing fatal panic, with a test that verifies event metadata and confirms the underlying error text is not logged. `src/data/ca_stores.rs` reaches 100% (120/120). The locked workspace/all-features/all-targets run passes 4,443 main-crate tests (11 ignored) at 89.010012% production-source line coverage (53,074/59,627); CI remains at 88.98% for headroom, and the project-wide 100% goal remains open.

Policy results now also verify the empty PASS terminal rendering and exception summary. `src/policy/mod.rs` improves to 98.94% (186/188); only JSON serialization error mapping remains uncovered. The locked workspace/all-features/all-targets run passes 4,443 main-crate tests (11 ignored) at 89.016721% production-source line coverage (53,078/59,627). CI now gates at 89.01%; project-wide 100% remains open.

Cipher tester coverage now exercises both STARTTLS hostname selection paths and invokes `test_all_protocols` through its trait interface; `src/ciphers/tester.rs` reaches 100% (83/83). The locked workspace/all-features/all-targets LLVM run passes at 89.026783% production-source line coverage (53,084/59,627). CI now gates at 89.02%; project-wide 100% remains open.

Worker supervision now has isolated completion and shutdown-join handling, with tests for normal task completion and task panics during either path. The locked workspace/all-features/all-targets LLVM run passes 4,456 main-crate tests (11 ignored) at 89.034919% production-source line coverage (53,112/59,653); `src/commands/worker.rs` reaches 95.37% (103/108), with one remaining LLVM-reported closing-brace line. CI remains gated at 89.02%; the project-wide 100% goal remains open.

Protocol tester coverage now exercises empty targets, connection timeouts, preferred-protocol selection through a local SSLv2 fixture, and both `ProtocolTestable` delegation methods. `src/protocols/tester.rs` reaches 100% (142/142). The locked workspace/all-features/all-targets LLVM run passes 4,458 main-crate tests (11 ignored) at 89.048330% production-source line coverage (53,120/59,653); CI now gates at 89.04%, and the project-wide 100% goal remains open.

API configuration tests now capture the generated temporary-key warning, assert its stable structured fields, and verify that the generated key is not logged. The cleanup-failure event also uses named structured fields while preserving its existing output contract. `src/api/config.rs` measures 97.35% (477/490); the locked workspace/all-features/all-targets LLVM run passes 4,447 main-crate tests (11 ignored) at 89.058388% production-source line coverage (53,126/59,653). CI now gates at 89.05%; the project-wide 100% goal remains open.

Health-check warning fields now use explicit structured values while preserving the existing queue and database failure events. Existing tests assert the degraded outcomes and confirm raw backend error content is omitted; `src/api/routes/health.rs` reaches 100% (55/55). The locked workspace/all-features/all-targets LLVM run passes 4,447 main-crate tests (11 ignored) at 89.086886% production-source line coverage (53,143/59,653). CI now gates at 89.08%; the project-wide 100% goal remains open.

Heartbleed TLS-record rejection logs now expose stable reason and length fields without serializing received payload bytes. Tests assert all five rejection reasons and confirm a distinctive payload marker is absent; `src/vulnerabilities/heartbleed/heartbeat_response.rs` reaches 100% (55/55). The locked workspace/all-features/all-targets LLVM run passes 4,447 main-crate tests (11 ignored) at 89.125442% production-source line coverage (53,166/59,653). CI now gates at 89.12%; the project-wide 100% goal remains open.

Prometheus queue collection warnings now use stable named fields and retain their existing redacted JSON shape. The route tests verify each queue failure and metrics omission; `src/api/routes/prometheus.rs` reaches 100% (94/94). The locked workspace/all-features/all-targets LLVM run passes 4,447 main-crate tests (11 ignored) at 89.143882% production-source line coverage (53,177/59,653). CI now gates at 89.13%; the project-wide 100% goal remains open.

HTTP middleware audit and trace-rejection events now use structured shorthand fields, preserving request ID, route-template, status, duration, and W3C trace-parent behavior. Its eight all-features tests pass, and `src/api/middleware/metrics.rs` measures 92.77% (77/83). The locked workspace/all-features/all-targets LLVM run passes 4,447 main-crate tests (11 ignored) at 89.150042% production-source line coverage (53,178/59,650). CI now gates at 89.14%; the project-wide 100% goal remains open.

Rate-limit diagnostics now use consistent named fields for allowed, exceeded, cleanup, eviction, admin, stream-ticket, and missing-auth outcomes; existing tests cover those paths and verify scopes and secrets stay out of logs. `src/api/middleware/rate_limit.rs` measures 95.58% (238/249). The locked workspace/all-features/all-targets LLVM run passes 4,447 main-crate tests (11 ignored) at 89.190277% production-source line coverage (53,202/59,650). CI now gates at 89.18%; the project-wide 100% goal remains open.

Advanced HTTP header rendering now also exercises enabled HSTS without `max-age`, an empty cookie list, and a detected proxy with no forwarding headers; `src/output/scanner_formatter/http_headers/advanced.rs` reaches 100% line coverage (130/130). The locked workspace/all-features/all-targets LLVM run passes 4,447 main-crate tests (11 ignored) at 89.195306% production-source line coverage (53,205/59,650). CI now gates at 89.19%; the project-wide 100% goal remains open.

Webhook validation now tests the default resolver with an IP literal without external DNS and exercises reqwest client-builder failure propagation. `src/security/webhook.rs` measures 99.32% line coverage (147/148). With the CI PostgreSQL fixture configured and Rust tests serialized, the locked workspace/all-features/all-targets LLVM run passes 4,449 main-crate tests (11 ignored) at 89.197888% production-source line coverage (53,211/59,655). The CI floor remains 89.19%; project-wide 100% coverage remains open.

Compliance report compatibility tests now deserialize older reports with the optional disclaimer omitted and verify the configured default. The locked workspace coverage remains 89.197888% (53,211/59,655); LLVM still reports `src/compliance/mod.rs` at 79/80 lines, so this test adds a regression check without changing the measured line total.

HTTP response request IDs now pass through a small header helper, with a test confirming CR/LF values are omitted; `src/api/middleware/metrics.rs` measures 94.19% line coverage (81/86). Stream-ticket tests also cover issuance and consumption for principals without a tenant scope. With the CI PostgreSQL fixture configured and Rust tests serialized, the locked workspace/all-features/all-targets LLVM run passes 4,452 main-crate tests (11 ignored) at 89.200107% production-source line coverage (53,215/59,658). CI remains gated at 89.19% pending a Linux measurement for this commit.

Worker lifecycle coverage now runs with `local_executor` both enabled and disabled, using the required database job backend for external-worker mode, and asserts the local-executor warning is absent there. `src/commands/worker.rs` improves from 103/108 to 104/108 lines. The aggregate workspace measurement remained 89.200107% (53,215/59,658); full coverage remains open.

Partial-scan vulnerability aggregation now verifies that an error marks the merged result inconclusive, adds diagnostic context once, and preserves existing details. `src/vulnerabilities/aggregation.rs` reaches 100% (58/58). The locked workspace/all-features/all-targets LLVM run passes 4,454 main-crate tests (11 ignored) at 89.225251% line coverage (53,230/59,658). Linux CI run 47265942844 measured the same 89.225251% and passed the 89.22% coverage floor.

Compliance rule tests now cover fail-closed empty allow/deny lists, the empty-pattern defaults, and whitespace/case normalization. `src/compliance/rule.rs` improves from 49/66 to 51/66 lines. The locked workspace/all-features/all-targets LLVM run passes 4,456 main-crate tests (11 ignored) at 89.230279% production-source line coverage (53,233/59,658). The 89.22% CI floor is confirmed by Linux run 47265942844; the latest main commit's CI is pending, and the project-wide 100% goal remains open.

Padding-oracle coverage now drives a loopback TLS 1.2 CBC handshake through the documented inconclusive timing-analysis result and checks setup-error classification. `src/vulnerabilities/padding_oracle_2016.rs` measures 130/136 lines. The locked workspace/all-features/all-targets LLVM run passes 4,457 main-crate tests (11 ignored) at 89.238660% production-source line coverage (53,238/59,658). CI's 89.22% floor is confirmed by Linux run 47265942844; the latest main commit's CI is pending, and the project-wide 100% goal remains open.

Key-exchange group tests now cover both failed SMTP STARTTLS negotiation and TLS probing after successful STARTTLS negotiation; `src/protocols/groups.rs` improves from 164/181 to 176/181 lines. The locked workspace/all-features/all-targets LLVM run passes 4,459 main-crate tests (11 ignored) at 89.260451% production-source line coverage (53,251/59,658). Linux CI run 47265942844 validated the 89.22% floor on its base commit; the latest main commit's CI is pending, and the project-wide 100% goal remains open.

mTLS tests now cover valid connector construction, malformed and unreadable PEM files, encrypted keys with missing or incorrect passwords, RSA/EC key types, and the structured warning for unsupported PEM items. `src/utils/mtls.rs` measures 130/133 executable source lines; LLVM does not attribute the three `tracing::warn!` macro body lines to the test even though the test captures the warning event. The locked workspace/all-features/all-targets run passes 4,464 main-crate tests (11 ignored) at 89.299004% production-source line coverage (53,274/59,658). Linux CI run 47270066678 measured 89.253746% (53,247/59,658) on its base commit; the CI floor has been raised to 89.25%, and validation for the latest main commit is pending. The project-wide 100% goal remains open.

Certificate-phase tests now cover the default TLS hostname, empty OpenSSL PEM output, an OCSP request without a leaf certificate, and a complete local OpenSSL certificate-analysis flow with validation disabled. `src/scanner/phases/certificate_phase.rs` improves from 61.40% to 73.95% (159/215 lines). The locked workspace/all-features/all-targets LLVM run passes 4,468 main-crate tests (11 ignored) at 89.344262% production-source line coverage (53,301/59,658). The 89.25% CI floor is based on Linux CI run 47270066678; validation of the latest main commit is pending, and the project-wide 100% goal remains open.

Strict revocation tests now cover hard-fail wrapping of parser errors, rejection of unknown status without network access, empty and multi-certificate chains, builder defaults, and result accessors. `src/certificates/revocation_strict.rs` improves to 87.69% (114/130 lines). The locked workspace/all-features/all-targets LLVM run passes at 89.404606% production-source line coverage (53,337/59,658); the 89.25% CI floor remains, and the project-wide 100% goal remains open.

Compliance terminal-report tests now exercise warning and not-applicable output, every failure severity, and the truncated passed-requirements summary. `src/compliance/reporter.rs` improves from 87.77% to 97.84% (272/278 lines). The locked workspace/all-features/all-targets LLVM run passes at 89.449864% production-source line coverage (53,364/59,658). The CI floor is now 89.34%, based on Linux run 47274122470 measuring 89.342586% (53,300/59,658); validation of the latest commit is pending, and the project-wide 100% goal remains open.

Cipher phase tests now exercise its `Default` implementation through the phase interface. `src/scanner/phases/cipher_phase.rs` improves to 91.76% (78/85 lines). The locked workspace/all-features/all-targets LLVM run passes at 89.456569% production-source line coverage (53,368/59,658); the CI floor remains 89.34% pending a Linux measurement for the latest commit, and the project-wide 100% goal remains open.

Analytics command coverage now seeds two SQLite scan records and runs a successful comparison through both terminal and JSON output paths. The locked workspace/all-features/all-targets LLVM run passes at 89.464950% production-source line coverage (53,373/59,658); the CI floor remains 89.34% pending a Linux measurement for the latest commit, and the project-wide 100% goal remains open.

The analytics fixture now also exercises JSON trends and dashboard generation with existing scan history. `src/commands/analytics.rs` improves to 98.18% (108/110 lines). The locked workspace/all-features/all-targets LLVM run passes at 89.490094% production-source line coverage (53,388/59,658); the CI floor remains 89.34% pending a Linux measurement for the latest commit, and the project-wide 100% goal remains open.

Scan executor cancellation-race handling is isolated and tested for a scan that completes, fails, or is aborted as cancellation arrives. Successful late results remain persisted and counted; failures and aborts publish their respective terminal progress. `src/api/jobs/executor.rs` improves to 577/711 lines. The locked workspace/all-features/all-targets LLVM run passes 4,488 main-crate tests at 89.547336% production-source line coverage (53,432/59,669); Clippy and formatting checks pass. The CI floor remains 89.34% pending Linux measurement for this advancement, and the project-wide 100% goal remains open.

Reverse PTR tests now verify that an IPv6 forward lookup rejects an address that differs from the original target using a local DNS fixture. `src/utils/reverse_ptr.rs` improves to 96/148 lines. The locked workspace/all-features/all-targets LLVM run passes at 89.493446% production-source line coverage (53,390/59,658); the CI floor remains 89.34% pending a Linux measurement for this commit, and the project-wide 100% goal remains open.

Linux CI run 47277632489 measured 89.454892% (53,367/59,658) on commit `1846efdf`; the CI coverage floor is raised to 89.45%. The latest main commit's CI is still queued, and project-wide 100% coverage remains open.

An executor-level cancellation-race test now drives a real `execute_scan_with_factory` run with a controlled queue and scan session. It verifies that a cancellation observed after scan completion preserves the completed job, progress event, and metric. The locked workspace/all-features/all-targets LLVM run passes 4,489 main-crate tests at 89.549012% production-source line coverage (53,433/59,669); `src/api/jobs/executor.rs` measures 578/711 lines. Formatting and Clippy pass. The 89.45% CI gate awaits Linux validation for this commit; project-wide 100% coverage remains open.

Removed a duplicate empty-resolution check from `Target` construction because both hostname resolver paths already reject empty results. All 78 network unit tests pass; `src/utils/network.rs` measures 435/517 lines. The locked workspace/all-features/all-targets LLVM coverage run passes at 89.553164% (53,431/59,664), and formatting and Clippy pass. The 89.45% CI gate remains in place; project-wide 100% coverage remains open.

Retry error-classification tests now cover each documented transient/permanent message pattern and confirm permanent DNS/refusal indicators take precedence over timeout text. The locked workspace/all-features/all-targets LLVM run passes all tests and benchmarks at 89.553164% production-source line coverage (53,431/59,664); the CI gate remains 89.45%, and the 100% project-wide goal remains open.

Stream-ticket signing now separates random-byte acquisition from the non-generic key-result validation, allowing the system-random failure path to be tested deterministically. `src/api/ws/tickets.rs` reaches 130/130 covered lines. The locked workspace/all-features/all-targets LLVM run passes 4,478 main-crate tests (11 ignored) plus integration tests and benchmarks at 89.557567% production-source line coverage (53,439/59,670); formatting and Clippy pass. The 89.45% CI gate remains, and project-wide 100% coverage remains open.

Analytics now has a direct test for compact JSON serialization when pretty output is disabled. `src/commands/analytics.rs` improves to 109/110 lines. The locked workspace/all-features/all-targets LLVM run passes 4,478 main-crate tests (11 ignored), integration tests, and benchmarks at 89.559243% production-source line coverage (53,440/59,670); the project-wide 100% goal remains open.

Revocation HTTP host resolution is factored into a system-resolver helper and tested with a numeric address, avoiding external DNS. `src/certificates/revocation/http.rs` measures 117/118 lines. The locked workspace/all-features/all-targets LLVM run passes 4,478 main-crate tests (11 ignored), integration tests, and benchmarks at 89.559068% production-source line coverage (53,439/59,669); the CI gate remains 89.45%, and the 100% goal remains open.

API server-error log macros now keep each structured event on one executable source line; existing response tests verify the emitted severity, code, classification, request context, and secret redaction. `src/api/models/error.rs` reaches 110/110 covered lines. The locked workspace/all-features/all-targets LLVM run passes 4,480 main-crate tests (11 ignored), integration tests, and benchmarks at 89.571776% production-source line coverage (53,443/59,665); formatting and Clippy pass. The 89.45% CI gate remains, and project-wide 100% coverage remains open.

Ticketbleed ticket-extraction errors now pass through a non-generic result handler, so the existing error-propagation test exercises the production error path in LLVM coverage. `src/vulnerabilities/ticketbleed/client_hello.rs` reaches 21/21 covered lines. The locked workspace/all-features/all-targets LLVM run passes 4,480 main-crate tests (11 ignored), integration tests, and benchmarks at 89.582356% production-source line coverage (53,452/59,668); formatting and Clippy pass. The CI gate remains 89.45%, and project-wide 100% coverage remains open.

Analytics config selection is isolated from database opening so the implicit `database.toml` fallback can be tested without filesystem or database side effects. `src/commands/analytics.rs` reaches 112/112 covered lines. Two identical locked workspace/all-features/all-targets LLVM runs passed 4,481 main-crate tests (11 ignored), integration tests, and benchmarks at 89.576001% production-source line coverage (53,450/59,670); formatting and Clippy pass. The 89.45% CI gate remains, and project-wide 100% coverage remains open.

The Linux CI coverage report for commit `82521de6` measured 89.572300% (53,446/59,668). The line-coverage gate is raised to 89.56%; the subsequent local run for `b5eb9d63` measured 89.576001% (53,450/59,670). Its CI run was canceled when the coverage-gate update was pushed; the latest main run is queued for validation. The project-wide 100% coverage goal remains open.

The unsupported-PEM mTLS test now asserts the structured warning fields and places the event macro on one source line so LLVM attributes it; `src/utils/mtls.rs` improves from 130/133 to 130/130 lines. The focused test and the locked all-workspace/all-features/all-targets LLVM run pass; the full run passes 4,492 main-crate tests (11 ignored), integration tests, and benchmarks at 89.578829% production-source line coverage (53,449/59,667). Formatting and Clippy pass. The 89.56% CI floor remains pending Linux validation for the latest commit; the 100% goal remains open.

The API request-metrics audit test now provides a peer address and asserts that it is recorded in the audit event, covering the client-IP extraction path without trusting forwarding headers. `src/api/middleware/metrics.rs` improves from 81/86 to 82/86 lines. The locked all-workspace/all-features/all-targets LLVM run passes 4,481 main-crate tests (11 ignored), integration tests, and benchmarks at 89.580505% (53,450/59,667); formatting and workspace Clippy pass. The 89.56% CI floor remains pending Linux validation for the latest commit; the 100% goal remains open.

Certificate policy tests now cover an unexpired certificate inside its expiry threshold and empty prohibited-signature entries. `src/policy/rules/certificate.rs` improves from 177/218 to 193/218 lines. The locked all-workspace/all-features/all-targets LLVM run passes 4,483 main-crate tests (11 ignored), integration tests, and benchmarks at 89.608997% (53,467/59,667); formatting and workspace Clippy pass. The CI floor remains 89.56%, and project-wide 100% coverage remains open.

Cipher policy tests now exercise the `MEDIUM` and `LOW` strength thresholds and the no-violation path when all ciphers satisfy forward-secrecy and AEAD requirements. `src/policy/rules/cipher.rs` improves from 183/202 to 189/202 lines. The locked all-workspace/all-features/all-targets LLVM run passes 4,485 main-crate tests (11 ignored), integration tests, and benchmarks at 89.619052% (53,473/59,667); formatting and workspace Clippy pass. The CI floor remains 89.56%, and project-wide 100% coverage remains open.

Retry logging now uses single-line structured events, and the existing retry log test verifies attempt, recovery, skip, and exhaustion events without exposing raw errors. `src/utils/retry.rs` measures 150/165 lines (90.91%). The locked all-workspace/all-features/all-targets LLVM run passes 4,485 main-crate tests (11 ignored), integration tests, and benchmarks at 89.656618% (53,473/59,642); formatting and workspace Clippy pass. The CI floor remains 89.56%, and project-wide 100% coverage remains open.

Monitor command tests now verify the successful alert message and propagate missing-domain-file and invalid-domain errors without adding a domain. `src/commands/monitor.rs` improves from 56/79 to 57/79 covered lines. The locked all-workspace/all-features/all-targets LLVM run passes 4,487 main-crate tests (11 ignored), integration tests, and benchmarks at 89.656618% (53,473/59,642); formatting and workspace Clippy pass. The 89.56% CI floor remains pending validation for the latest commit, and the 100% goal remains open.

Monitor setup is extracted into `prepare_monitor`, which production startup and tests now share; tests cover both configured domain sources and their failure paths without entering the daemon loop. `src/commands/monitor.rs` measures 68/87 lines. The locked all-workspace/all-features/all-targets LLVM run passes 4,487 main-crate tests (11 ignored), integration tests, and benchmarks at 89.663034% (53,484/59,650); formatting and workspace Clippy pass. The 89.56% CI floor remains, and project-wide 100% coverage remains open.

Global and per-scan WebSocket tests now assert structured events for ping, pong, text, binary, and close frames, including the scan identifier. The corresponding tracing macros keep event fields on one source line so LLVM attributes the executed macro locations. The focused WebSocket suite passes all 11 tests; the locked workspace/all-features/all-targets LLVM run passes 4,487 main-crate tests (11 ignored), integration tests, and benchmarks at 89.72% line coverage (53,484/59,614). The 89.56% CI floor remains; its latest Linux validation is still queued, and project-wide 100% coverage remains open.

DROWN SSLv2 classification tests now verify the structured event name, message type, outcome, and malformed-response reason across the response types already exercised. The response logger's macro locations are attributed by LLVM, and `src/vulnerabilities/drown/sslv2.rs` reaches 100% line coverage (68/68). The locked workspace/all-features/all-targets LLVM run passes 4,487 main-crate tests (11 ignored), integration tests, and benchmarks at 89.78% line coverage (53,484/59,572); the 89.56% CI floor awaits Linux validation, and project-wide 100% coverage remains open.

STARTTLS injection's `test_all` path now exercises SMTP, IMAP, and POP3 port selection with a no-network missing-address fixture. Shared probe-result recording removes duplicated outcome/error handling and has direct tests for vulnerable, safe, inconclusive, and error results. `src/vulnerabilities/starttls_injection.rs` reaches 100% line coverage (87/87). The locked workspace/all-features/all-targets LLVM run passes 4,489 main-crate tests (11 ignored), integration tests, and benchmarks at 89.84% line coverage (53,509/59,560); the 89.56% CI floor remains pending Linux validation, and project-wide 100% coverage remains open.

CAA checking now has deterministic injected command results for the `dig`-to-`host` fallback, command failures, and nonzero exits; high-level result handling is tested with both empty and authorized record sets. `src/certificates/caa.rs` improves from 63.13% to 79.05% line coverage (166/210). The locked workspace/all-features/all-targets LLVM run passes 4,491 main-crate tests (11 ignored), integration tests, and benchmarks at 89.89% line coverage (53,550/59,572); the 89.56% CI floor remains pending Linux validation, and project-wide 100% coverage remains open.

Scan WebSocket tests now verify the structured terminal-stream completion event and the close-handshake timeout event, alongside existing frame and lag assertions. The executed lag and timeout macros are placed on a single source line for LLVM attribution. `src/api/ws/progress.rs` improves from 62.07% to 66.06% line coverage (144/218). The locked workspace/all-features/all-targets LLVM run passes 4,491 main-crate tests (11 ignored), integration tests, and benchmarks at 89.91% line coverage (53,550/59,558); the 89.56% CI floor awaits Linux validation, and project-wide 100% coverage remains open.

DROWN's record reader now slices the already-bounds-checked buffer directly instead of retaining an unreachable empty-slice fallback. Its integration test now exercises both `TimedOut` and `WouldBlock` for an empty read. The full locked workspace run passes 4,491 tests (11 ignored) at 89.91% (53,550/59,558); `src/vulnerabilities/drown/read_io.rs` remains 42/43 covered lines, so no file-level 100% claim is made. Linux CI run 47323528796 produced a coverage artifact measuring 89.891224% (53,550/59,572) and passed the former 89.56% floor; the Rust CI floor is raised to 89.89%. Project-wide 100% coverage remains open.

Reverse PTR batch lookups now reuse one DNS resolver for the whole input and return an empty result without initializing DNS for an empty batch. A deterministic local DNS test covers both IPv4 and IPv6 records. The locked workspace/all-features/all-targets LLVM run passes 4,492 tests (11 ignored) at 89.91% (53,560/59,571); `src/utils/reverse_ptr.rs` measures 66.46% (107/161), so its remaining DNS and fallback paths still need coverage. Formatting passes, and project-wide 100% coverage remains open.

Cipher database tests now cover the empty fallback, filtering by forward secrecy/export/NULL, incomplete mapping fields, unknown encryption warnings, and embedded/cache error context. The two production error mappings are extracted into small functions so their diagnostics can be tested without corrupting the embedded dataset. `src/data/cipher_mapping.rs` now measures 100% (182/182). The locked workspace/all-features/all-targets LLVM run passes 4,496 main-crate tests (11 ignored), integration tests, and benchmarks at 89.97% (53,600/59,577); formatting, Clippy, and workflow linting pass. Project-wide 100% coverage remains open.

Linux PostgreSQL CI run 47332008735 measured 89.911198% production-source line coverage (53,561/59,571), so the enforced CI floor is raised from 89.89% to 89.91%. CI for the latest source commit is pending; the project-wide 100% coverage goal remains open.

Padding-oracle integration coverage now exercises a local TLS 1.2 peer offering only AES-GCM and verifies a conclusive “AES-CBC unsupported” result; the existing CBC peer still verifies the documented inconclusive timing limitation. The locked workspace/all-features/all-targets LLVM run passes 4,497 main-crate tests (11 ignored), integration tests, and benchmarks at 89.970962% production-source line coverage (53,602/59,577). `src/vulnerabilities/padding_oracle_2016.rs` improves to 132/136 lines (97.06%); its remaining uncovered lines are OpenSSL protocol-version setter failures and a blocking-task join failure.

A revocation URL resolver now rejects an empty hostname with `InvalidInput` before platform DNS lookup. This is deterministic across operating systems; Windows had treated an empty resolver query as local interface addresses. The regression test asserts the stable error kind without depending on OS resolver behavior.

`cargo llvm-cov` enables the project's nightly `coverage(off)` annotations automatically; setting `RUSTFLAGS` in CI would override required dependency flags, so no extra coverage cfg is needed. An earlier Linux artifact reported 93.75%, which could not be reproduced and remains unexplained. Linux CI run `47374713237` measured 90.013930% (53,633/59,583), matching the exact workspace/all-features/all-targets report format. The CI floor is now 90.00%; the project-wide 100% goal remains open.

A local JARM server test now returns a valid ServerHello for all ten probes and verifies successful fingerprint generation. Additional parser tests cover incomplete/non-handshake responses, empty and truncated extension lists, and malformed markers; the existing fixture now encodes ServerHello fields at protocol-defined offsets. JARM improves to 253/323 (78.33%). Full CI run `47374713237` passes on Linux, Windows, macOS, Rust stable/beta, Python 3.12/3.15, and quality/security gates at 90.013930% global line coverage. The project-wide 100% goal remains open.

Executor lifecycle, queue failure, semaphore closure, job span, and trace-parent diagnostics are formatted as single-line structured events so LLVM attributes the executed macro source lines accurately. The locked full-workspace/all-features/all-targets run passes and measures 90.065157% (53,632/59,548); `src/api/jobs/executor.rs` improves to 85.50% (578/676). The project-wide 100% coverage goal remains open.

Monitoring lifecycle and inventory events use the same single-line tracing format, and the invalid-configuration test now checks the structured failure event and its safe diagnostic fields. The locked full-workspace/all-features/all-targets run passes 4,512 main-crate unit tests and measures 90.157678% (53,633/59,488); `src/monitor/daemon.rs` measures 82.20% (351/427). The Rust CI floor is raised to 90.15%, pending Linux validation. Project-wide 100% coverage remains open.

CT streamer lifecycle events use single-line tracing calls for reliable LLVM line attribution; the loopback source-list constructor test also verifies the structured initialization event and source count. The locked full-workspace/all-features/all-targets run passes and measures 90.196936% (53,632/59,461); `src/ct_logs/streamer.rs` measures 75.87% (261/344). The Rust CI floor is raised to 90.19%, pending Linux validation. Project-wide 100% coverage remains open.

OpenSSL client tests now execute the configured argument branches and local version/cipher commands against a temporary fixture executable, including nonzero command outcomes. The locked full-workspace/all-features/all-targets run passes 4,503 main-crate unit tests (11 ignored) plus integration tests at 90.247389% (53,662/59,461); `src/external/openssl_client.rs` improves to 83.29% (329/395). The 90.19% Rust CI floor remains pending Linux validation. Project-wide 100% coverage remains open.

API server tests now exercise occupied-port startup failure without a local executor and ensure unexpected middleware errors map to safe internal API errors. The locked full-workspace/all-features/all-targets run passes 4,505 main-crate unit tests (11 ignored) plus integration tests at 90.262525% (53,671/59,461); `src/api/server.rs` measures 76.47% (260/340). The 90.19% Rust CI floor remains pending Linux validation. Project-wide 100% coverage remains open.

MX lookup events now keep structured tracing fields on their executed source line, and an isolated subprocess fixture covers successful `dig`, `nslookup` fallback, empty responses, and missing resolver commands without DNS access. The locked full-workspace/all-features/all-targets run passes 4,506 main-crate unit tests (11 ignored) plus integration tests at 90.367166% (53,679/59,401); `src/utils/mx.rs` measures 97.61% (449/460). The 90.19% Rust CI floor remains pending Linux validation. Project-wide 100% coverage remains open.

Scan export tests now run the configured JSON, CSV, HTML, XML, SARIF, and JUnit writers together and lock down all structured artifact kind names. The locked full-workspace/all-features/all-targets run passes 4,508 main-crate unit tests (11 ignored), integration tests, and benchmarks at 90.402518% (53,700/59,401); `src/commands/scan_exporter.rs` measures 82.88% (276/333). The 90.19% Rust CI floor remains pending Linux validation. Project-wide 100% coverage remains open.

SQLite migration tests now cover unreadable migration symlinks, non-UTF-8 migration names on Linux, and failure while recording a migration; migration lifecycle events also keep their fields on the executed source line. The locked full-workspace/all-features/all-targets run passes 4,509 main-crate unit tests (11 ignored), integration tests, and benchmarks at 90.432733% (53,708/59,390); `src/db/migrations.rs` measures 75.89% (192/253). The Rust CI floor is raised to 90.42%, pending Linux validation. Project-wide 100% coverage remains open.

Scan executor structured events are kept on single source lines for accurate LLVM attribution without changing their fields or behavior. The locked workspace/all-features/all-targets LLVM run passes and measures 90.538080% (53,709/59,322); `src/api/jobs/executor.rs` improves to 95.07% (578/608). Formatting, Clippy, workflow lint, diff checks, and focused executor tests pass. The Rust CI floor is raised to 90.50%, pending Linux validation; project-wide 100% coverage remains open.

Existing logging lifecycle, panic, shutdown, and monitor events are formatted on single source lines so LLVM attributes their executed structured fields; their names and payloads are unchanged. The full locked workspace/all-features/all-targets coverage run, with the local PostgreSQL test URL and serial test mode used by CI, passes 4,509 main-crate tests (11 ignored), integrations, and benchmarks at 90.585576% (53,710/59,292); `src/logging.rs` measures 88.78% (348/392). Formatting, Clippy, all 35 logging tests (2 manual load tests ignored), and workflow lint pass. The Rust CI floor is raised to 90.55%; project-wide 100% coverage remains open.

CT client tests now force the HTTP-client fallback, exhaust the 429 retry policy, reject an advertised oversized entries response, and reject oversized chunked STH bodies without downloading unbounded data. The full locked workspace/all-features/all-targets coverage run with the CI-equivalent PostgreSQL test URL and serial mode passes 4,513 main-crate tests (11 ignored), integrations, and benchmarks at 90.662483% (53,742/59,277); `src/ct_logs/client.rs` improves to 82.77% (197/238). The 90.55% gate passed on Linux in the preceding CI quality job; it is raised to 90.60%. Project-wide 100% coverage remains open.

Revocation HTTP tests now exercise the reqwest builder error propagation path through the same helper used by production. The full locked workspace/all-features/all-targets run with PostgreSQL and serial mode passes 4,514 main-crate tests (11 ignored), integrations, and benchmarks at 90.664642% (53,746/59,280); `src/certificates/revocation/http.rs` measures 99.21% (126/127). Formatting and its focused tests pass. One resolver line remains uncounted by local LLVM coverage despite the passing resolver test; project-wide 100% remains open.

The Windows CI migration fixture now initializes SQLx's tracking table before installing its rejection trigger, so the record-failure path no longer depends on Unix-only setup steps. The focused migration test passes locally; the full cross-platform CI rerun is pending. Coverage remains below the project-wide 100% goal.

CT client tests now cover truncated response bodies for both entries and STH requests, while the retry loop returns directly from all terminal paths instead of retaining an unreachable fallback. The locked full-workspace/all-features/all-targets coverage run with PostgreSQL and serial mode passes 4,517 main-crate tests (11 ignored), integrations, and benchmarks at 90.689161% (53,756/59,275). The Rust CI coverage floor is raised from 90.60% to 90.68%; project-wide 100% remains open.

A refused-loopback selected-scan test now enables every selectable vulnerability check, verifies the planned result count, and covers the selected orchestration paths without external network access. The locked full-workspace/all-features/all-targets coverage run with PostgreSQL and serial mode passes 4,518 main-crate tests (11 ignored), integrations, and benchmarks at 90.812315% (53,829/59,275); `src/vulnerabilities/tester/orchestration.rs` improves to 94.59% (594/628). The Rust CI coverage floor is raised from 90.68% to 90.80%; project-wide 100% remains open.

Webhook validation now strips IPv6 URL brackets before parsing literals and resolves IP literals directly, while retaining private-address rejection and DNS pinning for hostnames. Tests cover loopback IPv6 success, private IPv6 rejection, alert-manager defaults, and expiry messages for today and already-expired certificates. The locked full-workspace/all-features/all-targets LLVM run passes 4,522 main-crate tests (11 ignored), integrations, and benchmarks at 90.810182% (53,835/59,283); `src/monitor/alerts/mod.rs` measures 78.10% (321/411). The 90.80% Rust CI floor remains; project-wide 100% remains open.

The scan webhook signing-secret test now uses a loopback URL, avoiding public DNS dependence while still exercising the secret-configuration response. Alert webhook resolution uses an injectable resolver internally so tests cover public, private, empty, and failed DNS results without network access. The locked full-workspace/all-features/all-targets LLVM run passes 4,526 main-crate tests (11 ignored), integrations, and benchmarks at 90.839952% (53,869/59,301). The Rust CI coverage floor is 90.82%; project-wide 100% remains open.

Reverse PTR tests use an isolated UDP resolver for public IPv4/IPv6 lookup, SNI fallback, empty batches, invalid PTR records, and forward-lookup failures. The validator now reuses the same resolver for reverse and forward queries. The latest locked full-workspace/all-features/all-targets LLVM run passed 4,535 main-crate unit tests (11 ignored), integrations, and benchmark harnesses at 90.97% (53,956/59,311); `src/utils/reverse_ptr.rs` measures 98.79% (163/165), and `src/utils/network.rs` measures 87.04% (450/517). A loopback SCSV test verifies that an unanswered probe returns inconclusive after the response timeout; `src/protocols/fallback_scsv/network.rs` measures 64.65% (139/215). Project-wide 100% remains open.

TLS fallback severity now has direct tests for vulnerable and non-vulnerable results with and without TLS 1.3 support: vulnerable TLS 1.3+ servers are Medium, vulnerable legacy-only servers are High, and non-vulnerable results are Info. POODLE variant conversion has focused tests for all four vulnerability variants, safe and inconclusive outcomes, and filtering of classic SSLv3/TLS base probes. The full-workspace run passes after these changes; `src/vulnerabilities/tester/checks.rs` measures 86.22% (513/595), and `src/vulnerabilities/poodle/mod.rs` measures 100% (420/420).

A local HTTP proxy fixture verifies that scoped proxy settings route `connect_with_timeout` through CONNECT and safely return a proxy rejection without contacting the destination. A generated loopback TLS fixture also verifies successful TLS and cipher-support outcomes without certificate validation affecting the probe. Both tests pass in the latest full-workspace coverage run.

A loopback TLS fixture now exercises the complete TLS_FALLBACK_SCSV probe: the server accepts the baseline ClientHello, then returns the fatal inappropriate-fallback alert to the reconnecting SCSV probe. This verifies the protected outcome without external network access. The Rust CI coverage floor is raised from 90.82% to 90.93%, matching the last verified Linux workspace measurement (90.9328%); the project-wide 100% target remains open.

Session resumption outcome selection is isolated into a deterministic classifier and now tests full support, session-ID-only support, ticket-only support, unknown outcomes, and no support, including successful evidence taking precedence over an inconclusive secondary probe.

After that classifier test, the latest local macOS locked workspace/all-features/all-targets LLVM run passes 4,537 main-crate tests (11 ignored), integrations, and benchmark harnesses at 90.98% line coverage (53,970/59,322). The 90.93% Rust CI floor is based on the last verified Linux run; the current Linux run is pending. Project-wide 100% remains open.

Coverage review found the generic session-expiry validator was inlined into coverage-excluded test harness code, hiding its execution from LLVM attribution. Nightly coverage builds now keep that helper out of line; normal stable builds are unchanged. The expiry overflow guard was removed after proving its `i64`-bounded inputs cannot overflow `u64`, and the boundary test now checks the actual expiry edge.

The quick session-resumption probe now delegates its resumed-session interpretation to a deterministic classifier. Tests cover ticket-only, session-ID, unsupported, and inconclusive handshake outcomes without requiring a TLS server to manufacture every OpenSSL session state.

After the quick-probe classifier, the latest local macOS locked workspace/all-features/all-targets LLVM run passes 4,538 main-crate tests (11 ignored), integrations, and benchmark harnesses at 90.99% line coverage (53,981/59,329). The 90.93% Rust CI floor remains based on the last verified Linux measurement; the current Linux run is pending. Project-wide 100% remains open.

The session resumption STARTTLS setup now has a loopback SMTP failure test that verifies negotiation errors are returned with the protocol context rather than silently downgraded or misreported as an ordinary TLS handshake.

After the empty-address preflight test and removal of the unreachable QUIC filter, the latest local macOS locked workspace/all-features/all-targets LLVM run passes 4,540 main-crate tests (11 ignored), integrations, and benchmark harnesses at 91.02% line coverage (54,000/59,326). `src/vulnerabilities/tester/checks.rs` measures 86.49% (512/592). The Rust CI floor is still 90.93%; its Linux run for the current work is pending. Project-wide 100% remains open.

Cipher-summary collection now relies on `Protocol::all()`'s TCP/TLS-only contract rather than retaining an unreachable QUIC filter. The vulnerability scanner's TCP preflight also has a direct test for a target with no resolved addresses.

After the STARTTLS failure test, the latest local macOS locked workspace/all-features/all-targets LLVM run passes 4,539 main-crate tests (11 ignored), integrations, and benchmark harnesses at 91.02% line coverage (54,001/59,329). The 90.93% Rust CI floor remains based on the last verified Linux measurement; the current Linux run is pending. Project-wide 100% remains open.

A loopback POODLE fixture now drives the full malformed-record exchange: it reads the ClientHello, sends ServerHelloDone, receives the crafted record, and returns a TLS alert. A second fixture closes after the ClientHello and verifies the probe returns inconclusive before a useful handshake. Nightly coverage builds keep the exercised POODLE probe helpers out of line so LLVM attributes their execution to production code rather than the coverage-excluded test harness. The locked full-workspace/all-features/all-targets LLVM run passes 4,553 main-crate tests (11 ignored), integration tests, and benchmark harnesses at 91.07% line coverage (54,029/59,326); `src/vulnerabilities/poodle/network_probes.rs` measures 82.56% (142/172). CI's 91.02% floor is grounded in Linux run 47449942614; the latest changes are queued for CI validation. Project-wide 100% remains open.

The API server has loopback lifecycle tests for HTTP and HTTPS: they start the real listeners with a temporary SQLite job backend, serve `/health`, verify HSTS on HTTPS, and shut down through an injected future. The HTTP test uses the default local executor, exercising its startup and shutdown path; `run()` still uses the configured OS shutdown signal path. Policy route tests cover directory creation failure, legacy ownership restoration, and stored-policy parse failures. Delegated-credential transcript tests cover malformed extension and certificate-list lengths; an unreachable cursor condition in the parser was removed. The full locked workspace/all-features/all-targets LLVM run passes 4,559 main-crate tests (11 ignored), integration tests, and benchmark harnesses at 91.16% line coverage (54,082/59,329), up from 91.15%. Linux CI run 47453966499 measured 91.0798% (54,034/59,326), so the CI floor is 91.07%; validation on the current HEAD is queued. Project-wide 100% remains open.

A loopback TLS fixture exercises ALPN negotiation with and without a shared protocol, plus conclusive SPDY negotiation failures; `src/protocols/alpn.rs` measures 82.23% line coverage (236/287) across the full workspace run. Dedicated production-path integration tests call the public SPDY probe against loopback servers that reject and negotiate SPDY. The locked full-workspace/all-features/all-targets LLVM run passes 4,560 main-crate tests (11 ignored), integration tests, and benchmarks at 91.19% line coverage (54,105/59,329). Linux CI run 47462740734 measured 91.196548% (54,106/59,329); the coverage gate is raised from 91.07% to 91.19%. Project-wide 100% remains open.

`ChangeTracker::detect_changes` now indexes each two-scan window directly instead of retaining an impossible short-window fallback (`windows(2)` always yields pairs). The 22 focused analytics tests and locked full-workspace/all-features/all-targets LLVM run pass; the latest local result is 91.19% (54,104/59,329). The Linux-verified CI coverage floor remains 91.19%. Project-wide 100% remains open.

The loopback certificate fixture now also exercises `test_cipher_selection` through a successful TLS 1.2 handshake and verifies the negotiated cipher. The locked full-workspace/all-features/all-targets LLVM run passes 4,549 main-crate tests (11 ignored), integrations, and benchmarks at 91.23% (54,123/59,329) locally. The CI floor remains at 91.19% until Linux validates this commit. Project-wide 100% remains open.

That fixture now also runs all four TLS cipher-order comparisons over loopback and checks the full result set. The locked full-workspace/all-features/all-targets LLVM run passes 4,549 main-crate tests (11 ignored), integrations, and benchmarks at 91.25% (54,138/59,329) locally. The CI floor remains at 91.19% until Linux validates this commit. Project-wide 100% remains open.

A loopback BEAST regression now distinguishes a reachable TCP service that rejects both SSLv3 and TLS 1.0 from an inactive target. The locked full-workspace/all-features/all-targets LLVM run passes 4,550 main-crate tests (11 ignored), integrations, and benchmarks at 91.27% (54,149/59,329); `src/vulnerabilities/tester/checks.rs` measures 88.18% (522/592). Linux run 47469692489 measured 91.258912%, so the CI floor is raised from 91.19% to 91.25%. Project-wide 100% remains open.

A loopback POODLE SSL case now verifies that an open TCP port with a rejected SSLv3 probe is a conclusive non-vulnerable result. The locked full-workspace/all-features/all-targets LLVM run passes 4,551 main-crate tests (11 ignored), integrations, and benchmarks at 91.29% (54,160/59,329); `src/vulnerabilities/tester/checks.rs` measures 90.03% (533/592). The Linux-verified CI floor remains 91.25%; validation of this commit is queued. Project-wide 100% remains open.

The generated certificate fixture now carries the RFC 9345 DelegationUsage OID and verifies that certificate-only delegated-credential analysis detects authorization while leaving the credential itself unobserved. Full locked workspace coverage remains 91.29% (54,161/59,329); `src/certificates/advanced.rs` measures 93.66% (694/741). All 4,551 main-crate tests pass (11 ignored), with integration tests, benchmarks, and Clippy passing. Project-wide 100% remains open.

The empty-batch CT streamer test now captures and verifies the structured warning event, requested index range, and retry outcome. The locked full-workspace/all-features/all-targets LLVM run passes 4,551 main-crate tests (11 ignored), integrations, and benchmarks at 91.29% (54,162/59,329); `src/ct_logs/streamer.rs` remains 75.87% (261/344). The Linux-verified CI floor remains 91.25%. Project-wide 100% remains open.

Scanner SNI tests now cover explicit custom names, random generation for IP targets, and the no-SNI IP path. The locked full-workspace/all-features/all-targets LLVM run passes 4,554 main-crate tests (11 ignored), integrations, and benchmarks at 91.30% (54,170/59,329); `src/scanner/service.rs` measures 82.60% (337/408). The Linux-verified CI floor remains 91.25% pending CI results for this commit. Project-wide 100% remains open.

Scanner initialization now also verifies a safe structured warning for a malformed IP override that reaches the initialization boundary, and finalization tests cover rating and preflight metadata. The latest locked full-workspace/all-features/all-targets LLVM run passes 4,556 main-crate tests (11 ignored), integrations, and benchmarks at 91.32% (54,177/59,329); `src/scanner/service.rs` measures 84.31% (344/408). The Linux-verified CI floor remains 91.25%; CI is pending. Project-wide 100% remains open.

JARM completion now has a mixed-outcome loopback test: one valid ServerHello followed by nine refused probes yields a structured `partial` event with no target hostname or address. The locked full-workspace/all-features/all-targets LLVM run passes 4,558 main-crate tests (11 ignored), integrations, and benchmarks at 91.32% (54,180/59,329); `src/fingerprint/jarm.rs` measures 79.26% (256/323). The Linux-verified CI floor remains 91.25%; CI is pending. Project-wide 100% remains open.

Linux CI run 47476315016 measured 91.328% line coverage (54,184/59,329) after the SNI, scanner-finalization, and JARM tests. The Rust coverage gate is raised to 91.30%, leaving a small margin below that Linux result; the complete run is still in progress. Project-wide 100% remains open.

JA3S tests now cover malformed database JSON, empty-database accessors, unknown version/cipher/extension values, Fastly/CloudFront/generic CDN headers, HAProxy/nginx and sticky cookies, and remaining server-type labels. The locked full-workspace/all-features/all-targets LLVM run passes 4,563 main-crate tests (11 ignored), integrations, and benchmark harnesses at 91.37% (54,211/59,329); `src/fingerprint/ja3s.rs` measures 86.15% (224/260). Clippy passes. The Linux-verified CI floor remains 91.30% pending the next coverage artifact. Project-wide 100% remains open.

Trust-chain tests now also execute the explicit weak-validation mode in an isolated child process, covering known self-signed, intermediate-signature, and trusted-root paths with unavailable DER bytes without leaking environment changes into parallel tests. The locked full-workspace/all-features/all-targets LLVM run passes 4,564 main-crate tests (11 ignored), integrations, and benchmark harnesses at 91.42% (54,239/59,329); `src/certificates/validator/trust_chain.rs` measures 79.53% (171/215). Clippy passes. The Linux-verified CI floor remains 91.30% pending this commit's CI run. Project-wide 100% remains open.

JA3S extension-name tests now cover every registered extension ID and the unknown-ID fallback. The locked full-workspace/all-features/all-targets LLVM run passes 4,565 main-crate tests (11 ignored), integrations, and benchmark harnesses at 91.45% (54,259/59,329); `src/fingerprint/ja3s.rs` measures 93.46% (243/260). Clippy and formatting checks pass. The Linux-verified CI floor remains 91.30% pending this commit's CI run. Project-wide 100% remains open.

HTTP security-header tests now exercise the async checker without triggering external preload lookup, `unsafe-eval` CSP detection, and every severity display value. The locked full-workspace/all-features/all-targets LLVM run passes 4,568 main-crate tests (11 ignored), integrations, and benchmark harnesses at 91.52% (54,295/59,329); `src/http/headers.rs` measures 95.18% (415/436). Clippy and formatting checks pass. The Linux-verified CI floor remains 91.30% pending this commit's CI run. Project-wide 100% remains open.

Monitor configuration tests now cover save/load round-tripping and write failures, all enabled alert channels, valid multi-recipient email, PagerDuty key validation, webhook header-value rejection, and malformed webhook URLs. The locked full-workspace/all-features/all-targets LLVM run passes 4,573 main-crate tests (11 ignored), integrations, and benchmark harnesses at 91.56% (54,323/59,329); `src/monitor/config.rs` measures 86.38% (222/257). Clippy and formatting checks pass. The Linux-verified CI floor at that point was 91.30%. Project-wide 100% remains open.

Monitor configuration tests now also cover missing and malformed files, valid and invalid CT discovery suffixes, invalid SMTP hosts, and invalid recipients. The locked full-workspace/all-features/all-targets run passes with 4,587 main-crate tests and workspace integration targets. Its CI-compatible LLVM JSON line metric is 91.55% (54,062/59,051); `src/monitor/config.rs` measures 91.83% (236/257). Formatting checks pass. Project-wide 100% remains open.

Configuration observability coverage now also checks invalid UTF-8 reads and structured WARN events for malformed configuration and unsafe webhook URLs, including unsupported schemes. The locked workspace/all-features/all-targets LLVM run passes 5,107 tests (63 ignored) at 91.561532% using the CI JSON metric (54,068/59,051); `src/monitor/config.rs` measures 94.163424% (242/257). CI Linux run `47481456158` measured 91.569047% (54,327/59,329) with the previous gate, so the CI floor is raised to 91.50%; validation of that new floor is pending. The remaining config lines are the structured logging macro's field lines (covered by the integration event assertions but not individually attributed by LLVM) and TOML serialization error formatting, which cannot be induced for the current serializable config schema. Project-wide 100% remains open.

A Linux-only API integration test now drives runtime credential rotation through `ApiCredentialStore` against `/dev/full` and `/dev/null`, checking that write/sync failures preserve the previous secret. It was added after the 91.561532% local full-workspace measurement and requires Linux execution for coverage evidence; the corresponding CI run is pending.

Dashboard analytics integration coverage now also executes the PostgreSQL query paths for vulnerability, protocol, and cipher distributions against an isolated schema. The locked full-workspace/all-features/all-targets LLVM run passes 5,108 tests (63 ignored) at 91.597094% line coverage (54,089/59,051); `src/db/analytics/dashboard_generator.rs` measures 90.220821% (286/317). The local PostgreSQL integration test passes. Linux CI validation is pending, and project-wide 100% remains open.

That PostgreSQL dashboard fixture now also checks ungraded scans, disabled and unknown protocols, SSLv3 color selection, and all cipher-strength buckets. The refreshed locked full-workspace/all-features/all-targets LLVM run passes 5,108 tests (63 ignored) at 91.607255% (54,095/59,051); `src/db/analytics/dashboard_generator.rs` measures 92.113565% (292/317). Clippy, formatting, and the focused PostgreSQL test pass. Project-wide 100% remains open.

Dashboard tests now induce and assert the PostgreSQL error handling for all three distribution queries. A CT streaming test also verifies that a panicking entry sink is contained by its Tokio output task and reported as a structured task failure. The refreshed locked full-workspace/all-features/all-targets LLVM run passes 5,109 tests (63 ignored) at 91.619109% (54,102/59,051); `src/db/analytics/dashboard_generator.rs` measures 94.006309% (298/317), and `src/ct_logs/streamer.rs` 76.162791% (262/344). Clippy and formatting pass. Linux CI validation is queued; project-wide 100% remains open.

Multi-IP inconsistency tests now cover missing certificates and ciphers, legacy protocol severity, ticket and caching mismatches, equal and differing ALPN lists, equal backend results, and equal/different ratings. The refreshed locked full-workspace/all-features/all-targets LLVM run passes 5,115 tests (63 ignored) at 91.729183% (54,167/59,051); `src/scanner/inconsistency.rs` measures 99.468085% (374/376). Clippy and formatting pass. Linux CI validation is pending; project-wide 100% remains open.

Cipher orchestration tests now exercise protocol filtering and pool configuration, adaptive concurrency, successful and failed handshakes, pooled/direct connections, retries, and aggregation fallback. The focused module suite passes 38 tests; the refreshed locked workspace/all-features/all-targets LLVM report measures 91.789850% (54,458/59,329), with `src/ciphers/tester/orchestration.rs` at 80.9375% (259/320). Clippy, formatting, and whitespace checks pass. Linux CI validation is pending; project-wide 100% remains open.

Webhook SSRF coverage now verifies that a loopback literal is rejected when its injected DNS result contains a non-loopback address. All 22 focused webhook tests pass; the last complete workspace measurement remains 91.789850% pending a refreshed full run. Linux CI validation for the previous coverage advancement is pending; project-wide 100% remains open.

The Rust CI coverage floor is now 91.56%, set below the verified Linux result of 91.569047% from run `47481456158`; the current main-branch run will validate this gate against the latest changes. The line-coverage artifacts remain archived for 14 days. Project-wide 100% remains open.

HTTP CONNECT proxy tests now exercise the successful `test_proxy` path against a loopback proxy, including request authority, response status, and header termination. All 33 focused proxy tests pass; the refreshed locked workspace/all-features/all-targets LLVM run measures 91.815133% (54,473/59,329), and `src/utils/proxy.rs` measures 85.840708% (194/226). The CI floor remains 91.56% pending Linux validation of the latest changes; project-wide 100% remains open.

Change-tracker tests now verify that Critical sorts before High and exercise successful SQLite leaf-certificate decoding, including `created_at`; the module reaches 100% line coverage (348/348). The refreshed locked workspace/all-features/all-targets LLVM run passes and measures 91.818504% overall (54,475/59,329). The CI floor remains 91.56% pending Linux validation; project-wide 100% remains open.

Compliance status formatting now explicitly covers the `Pass` display value; `src/compliance/mod.rs` reaches 100% line coverage (80/80). The refreshed locked workspace/all-features/all-targets LLVM run passes and measures 91.821875% (54,477/59,329). Clippy and formatting checks pass; Linux CI validation is pending. Project-wide 100% remains open.

Compliance report tests now cover all HTML requirement status classes, global Warning status, HTML escaping of violation text, pretty JSON, CSV rows without violations, and Medium terminal severity. The refreshed locked workspace/all-features/all-targets LLVM run measures 91.830302% (54,482/59,329); `src/compliance/reporter.rs` is 99.640288% (277/278). Its sole remaining reported line is a closing brace after an exercised `passed_reqs.len() > 5` branch, which LLVM assigns zero execution count; I have left formatting and coverage instrumentation unchanged. Linux CI validation is pending; project-wide 100% remains open.

Rating-change tests now cover rationale-only changes, unchanged categories, and overall grade changes when scores are unavailable. `src/db/analytics/change_tracker/ratings.rs` reaches 100% line coverage (111/111). The refreshed locked workspace/all-features/all-targets LLVM run passes at 91.831988% (54,483/59,329); focused tests, Clippy, formatting, and whitespace checks pass. Linux CI validation is pending; project-wide 100% remains open.

Fallback SCSV tests now capture structured events for empty address inventories and protected/vulnerable loopback outcomes, asserting stable event names and outcomes. All 24 focused tests pass. The full-workspace LLVM metric remains 91.831988% (54,483/59,329), and `src/protocols/fallback_scsv/network.rs` remains 64.651163% (139/215); tracing macro field lines are emitted and asserted but LLVM does not count those expansion lines as covered. Project-wide 100% remains open.

Adaptive timeout coverage now verifies that a success streak is reset when a timeout follows recovery. The focused test, full locked workspace/all-features/all-targets LLVM run (4,605 unit tests plus integration and benchmark targets), Clippy, formatting, and whitespace checks pass. The latest full report measures 91.833673% (54,484/59,329); `src/utils/adaptive.rs` remains 99.375% (159/160). The updated CI run is pending; project-wide 100% remains open.

Revocation HTTP tests now cover successful IP-literal resolution, deterministic invalid-host resolver errors, and reqwest client-builder errors. Focused tests, Clippy, formatting, and a complete locked workspace/all-features/all-targets LLVM run pass. The latest run measures 91.831988% (54,483/59,329); `src/certificates/revocation/http.rs` remains 99.212598% (126/127), with the wrapper's client-construction error propagation line still unexecuted. Project-wide 100% remains open.

DROWN SSLv2 reader tests now exercise empty timeout errors and partial reads followed by a connection reset. The focused test, Clippy, formatting, and full locked workspace/all-features/all-targets LLVM run pass; the refreshed report measures 91.833673% (54,484/59,329). The DROWN reader remains 42/43 lines (97.674%), while both timeout guards and the partial-reset path are now exercised. Project-wide 100% remains open.

Retry event tests now capture the `retry.error.classified` JSON event and verify its stable reason/outcome fields while ensuring raw network error text is not emitted. The focused test, Clippy, formatting, and full locked workspace/all-features/all-targets LLVM run pass at 91.833673% (54,484/59,329); `src/utils/retry.rs` remains 150/165 lines. LLVM does not count the tracing macro field expansion lines despite the captured event assertions, so the global line percentage is unchanged. Project-wide 100% remains open.

The Rust CI coverage floor is now 91.80%, below Linux run `47495965879`'s verified 91.840415% (54,488/59,329) and the latest local 91.833673% (54,484/59,329). The new floor will be verified by the next `main` run; the project-wide 100% objective remains open.

Monitoring webhook URL validation now tests a password-only URL (`https://:secret@example.com`) so credentials are rejected even when the username is empty. The focused test, Clippy, formatting, and full locked workspace/all-features/all-targets LLVM run pass; the refreshed report measures 91.831988% (54,483/59,329), with `src/monitor/config.rs` at 242/257 lines. This adds a credential validation branch case; it does not change the line-coverage total. Project-wide 100% remains open.

A public-API alert-delivery integration test now exercises duplicate suppression, verifies delivered/deduplicated/failed event properties, confirms failed delivery can be retried, and checks that diagnostic output omits private details. It covers the previously unexecuted duplicate-return path in `src/monitor/alerts/mod.rs`; the focused test and full locked workspace/all-features/all-targets LLVM run pass (4,598 unit tests; 11 ignored). The local macOS aggregate is 91.206661% (54,112/59,329); CI Linux validation of this addition is pending, and project-wide 100% remains open.

The alert-delivery integration test now also covers the no-channel path: it asserts a WARN event and successful return without logging alert content. Both integration cases pass, and the focused Clippy check and formatting validation pass. A full workspace measurement for this additional case and Linux CI validation are pending; project-wide 100% remains open.

Policy storage now has a regression test for reading legacy policy files without owner metadata; `read_policy_owner` correctly returns `None` for authorization fallback. The focused test and formatting checks pass. The full-workspace coverage and Linux CI runs for this change are pending; project-wide 100% remains open.

The scan WebSocket handler's no-credential/no-ticket fallback now has direct route coverage, separate from middleware rejection and valid ticket consumption. Its focused test passes, and LLVM reports execution at the previously uncovered unauthorized return in `src/api/routes/scans.rs`; project-wide 100% remains open.

Policy storage tests now cover missing files, invalid UTF-8, and oversized owner metadata reads. Both readers return generic internal errors for filesystem/read failures without exposing the temporary path, and the owner reader rejects oversized files before reading. The focused tests, Clippy, formatting, and whitespace checks pass; full-workspace coverage and Linux CI validation are pending. Project-wide 100% remains open.

Linux coverage run `47509150883` measured 91.843786% (54,490/59,329) on the full Rust workspace, so the CI floor is raised from 91.80% to 91.82%. This leaves margin beneath the verified result; the project-wide 100% target remains open.

Strict revocation status handling is now isolated from network retrieval and directly tested for revoked, error, unknown, good, and not-checked outcomes in hard-fail mode, plus revoked preservation in soft-fail mode. All 13 `revocation_strict` tests pass under LLVM; full-workspace measurement and CI validation of the current code are pending. Project-wide 100% remains open.

ASN mass-scan construction now has deterministic tests for mixed enumerable and oversized announcements, all-oversized rejection, and the aggregate host-count safety limit. The network lookup remains separate from the local prefix-to-target behavior, so these checks run without RIPEstat access. All 19 focused `mass_scan` tests pass; full-workspace coverage and CI validation of this change are pending. Project-wide 100% remains open.

DROWN now has a loopback integration test for the full confirmed-vulnerability path, including the second SSLv2 export-cipher probe and the final public result fields. It uses two local connections and requires no external service. In Linux run `47512453075`, the file measured 92.06% line coverage (116/126) and the workspace measured 91.98672037% (54,584/59,339); its coverage job passed. Other CI jobs are still in progress, and project-wide 100% remains open.

Linux CI run `47512453075` measured 91.98672037% Rust workspace line coverage (54,584/59,339) and passed its coverage gate. The enforced floor is raised from 91.82% to 91.96%, below that verified result; the project-wide 100% objective remains open.

Protocol auto-detection tests now exercise the public `detect` result assembly for a STARTTLS banner and an unrecognized response on an HTTP-hinted port, including `requires_starttls`, the port fallback, and preserved unknown-response fields. All 26 focused module tests pass; a focused LLVM run reports 83.23% (129/155) for the file when only this module's tests run. Full-workspace coverage and CI validation of this change are pending; project-wide 100% remains open.

ROBOT oracle classification now tests the public response-classification path with three distinct responses, verifying selection of the strongest divergence, and the inconclusive result for a single response pattern. All nine focused tests pass; focused LLVM coverage reports 72.04% (67/93) when only this module's tests run. Full-workspace coverage and CI validation of this change are pending; project-wide 100% remains open.

CRL validation tests now use local signed DER fixtures to exercise accepted `Good` and `Revoked` outcomes and rejection of an expired CRL through the real loopback HTTP path. The eight focused CRL HTTP tests pass; full-workspace coverage and Linux CI validation are pending. Project-wide 100% remains open.

Fingerprint-phase coverage now executes the successful JA3 path through `FingerprintPhase::execute`, matches its deterministic hash against a temporary signature database, and asserts that both the signature and requested raw ClientHello are stored without network access. The focused test and all-target/all-feature Clippy pass; full-workspace coverage and Linux CI validation are pending. Project-wide 100% remains open.

TLS_FALLBACK_SCSV aggregation now has a loopback test where the baseline succeeds but the reconnect fails, proving that the per-IP result and aggregate remain inconclusive. The focused test, formatting, and all-target/all-feature Clippy pass; full-workspace coverage and Linux CI validation are pending. Project-wide 100% remains open.

CCS injection now has a loopback regression test for a peer that closes after receiving ClientHello; the scanner classifies the handshake as failed without reporting a vulnerability. The focused test, formatting, and all-target/all-feature Clippy pass; full-workspace coverage and Linux CI validation are pending. Project-wide 100% remains open.

CCS loopback coverage now also verifies both conclusive outcomes: a complete fatal alert is not vulnerable, while acceptance of the premature ChangeCipherSpec is vulnerable. Both focused tests and all-target/all-feature Clippy pass; full-workspace coverage and Linux CI validation are pending. Project-wide 100% remains open.

CCS record parsing now has a loopback test that splits a fatal alert across TCP reads and verifies the scanner reassembles the record before classifying it as not vulnerable. The focused test and all-target/all-feature Clippy pass; full-workspace coverage and Linux CI validation are pending. Project-wide 100% remains open.

Linux CI run `47517093193` measured 92.0996309341% Rust workspace line coverage (54,651/59,339) and passed the 91.96% gate. Coverage rose from 91.98672037%; `src/vulnerabilities/ccs.rs` is now 137/173 lines (79.19%) and `src/certificates/revocation/crl.rs` is 123/143 (86.01%). The gate is raised to 92.08%, below the verified Linux result. CI's remaining platform and quality jobs are still in progress; the project-wide 100% objective remains open.

CT log streaming now exercises the public no-sink human-readable output path using a local test server; the focused test confirms one entry is fetched and printed. Project-wide coverage and CI validation of this change are pending; the 100% objective remains open.

Fingerprint-phase coverage now executes successful JA3S and JARM captures against local ServerHello fixtures, including SMTP STARTTLS negotiation. JA3S loads a temporary matching signature, combines it with an HTTP Cloudflare header, and verifies CDN classification; the tests check fingerprint storage and requested raw ServerHello storage. The focused tests pass; full-workspace coverage and CI validation are pending. Project-wide 100% remains open.

Linux CI run `47519132389` measured 92.1030013987% Rust workspace line coverage (54,653/59,339) and passed its coverage job. The enforced floor is raised from 92.08% to 92.09%, below that verified result; validation of the JA3S/JARM additions is pending in the latest `main` run. Project-wide 100% remains open.

Linux CI run `47520430715` measured 92.1468174388% Rust workspace line coverage (54,679/59,339) with the JA3S and JARM phase tests and passed the 92.09% gate. `src/scanner/phases/fingerprint_phase.rs` reached 85.4167% (123/144), and `src/ct_logs/streamer.rs` reached 76.7442% (264/344). The gate is raised to 92.13%, below the verified Linux result; the added JA3S signature-match assertion is pending CI validation. Project-wide 100% remains open.

Linux CI run `47521613210` measured 92.1485026711% Rust workspace line coverage (54,680/59,339) with JA3S signature matching and passed the 92.13% gate. `src/scanner/phases/fingerprint_phase.rs` measured 85.4167% (123/144), and `src/protocols/fallback_scsv/network.rs` measured 65.1163% (140/215). The gate is raised to 92.14%, below the verified result; SCSV empty-response and unresolved-JARM tests are awaiting the latest CI run. Project-wide 100% remains open.

Certificate fingerprint tests now cover SHA-256 colon-separated uppercase formatting, invalid DER rejection, and invalid expiry-date handling. The focused tests pass and are included in Linux CI run `47524168443` below. Project-wide 100% remains open.

Linux CI run `47524168443` measured 92.1923187111% Rust workspace line coverage (54,706/59,339) on `bae0745e`; `src/certificates/parser/fingerprints.rs` measured 77.2152% (61/79). The CI floor was raised from 92.14% to 92.18%, below the verified measurement; run `47527109848` below validates the new floor. Project-wide 100% remains open.

TLS_FALLBACK_SCSV now has a loopback test for a peer that accepts the baseline but closes without a probe response; the scanner returns an inconclusive result and emits the corresponding event. The focused test passes and the test is included in Linux CI run `47524168443` above. Project-wide 100% remains open.

Fingerprint-phase coverage now also verifies that an explicitly requested JARM probe with no resolved target addresses is reported as a non-fatal phase outcome and does not store a fingerprint. The focused test passes and is included in Linux CI run `47524168443` above. Project-wide 100% remains open.

CRL failure diagnostics now have a JSON-level test for the stable event name, normalized error code, and duration. The focused test, Clippy, and formatting pass; the test is included in Linux CI run `47527109848` below. Project-wide 100% remains open.

TLS_FALLBACK_SCSV now also tests a peer that closes after receiving the baseline ClientHello; the verdict stays inconclusive and the structured baseline event is asserted. The focused test passes and the test is included in Linux CI run `47527109848` below. Project-wide 100% remains open.

Certificate expiry phrase tests now exercise singular and plural year/month/day combinations for future and expired certificates. The focused test passes and the test is included in Linux CI run `47527109848` below. Project-wide 100% remains open.

Linux CI run `47527109848` for `114573ef` measured 92.1940039434% Rust workspace line coverage (54,707/59,339) and passed the 92.18% gate. `src/certificates/parser/fingerprints.rs` reached 78.4810% (62/79); `src/certificates/revocation/mod.rs` remained 71.3115% (87/122), and `src/protocols/fallback_scsv/network.rs` remained 65.1163% (140/215). The new tests are covered by this run; project-wide 100% remains open.

Because run `47527109848` verified 92.1940039434%, the Rust CI coverage floor is raised to 92.19%. Validation of the updated gate on current `main` is pending; project-wide 100% remains open.

Certificate expiry countdown tests now force both "expires today" and "expired today" outcomes using UTC timestamps one hour from the current time. The focused test and formatting pass; full-workspace coverage is pending. Project-wide 100% remains open.

The key-exchange group enumeration test now reserves and releases a loopback ephemeral port before probing, replacing its assumption that port 9 is closed. The focused test passes, and targeted LLVM coverage confirms the connection-failure branch executes; full workspace measurement in CI is pending. Project-wide 100% remains open.

Signature enumeration's unreachable-target test now uses a reserved-and-released loopback port instead of assuming port 9 is closed. Focused validation and full-workspace CI coverage are pending. Project-wide 100% remains open.

CT streamer initialization now has a loopback test proving that a source-list transport failure propagates from `SourceManager` and prevents startup. The focused test, targeted LLVM run, Clippy, formatting, and diff checks pass; full-workspace CI coverage is pending. Project-wide 100% remains open.

The TLS_FALLBACK_SCSV record reader now has a loopback test for rejecting an oversized advertised record before allocating or reading its body. The focused test passes; full-workspace CI coverage is pending. Project-wide 100% remains open.

The same reader now also has a loopback test for clean EOF before any TLS header bytes arrive. The focused test passes; full-workspace CI coverage is pending. Project-wide 100% remains open.

The SCSV response classifier now relies on its preceding length checks before indexing the alert description, removing two unreachable branches. Existing malformed, truncated, and alert-variant tests cover the remaining cases; full-workspace validation is pending. Project-wide 100% remains open.

Baseline SCSV parsing also verifies a reported read length cannot exceed its supplied bytes; a focused regression assertion covers this inconsistent-read boundary. Full-workspace validation is pending. Project-wide 100% remains open.

OCSP validity now has an end-to-end regression test using a trusted, signed response whose `nextUpdate` expired in 2020; the expected result is `Error`, never `Good`. The fixture contains certificates and a response only, with no private key. Focused and full-workspace validation are pending. Project-wide 100% remains open.

A second signed OCSP fixture verifies a valid `unknown` certificate status remains `Unknown`, distinct from a missing certificate status. Focused and full-workspace validation are pending. Project-wide 100% remains open.

Alert-manager configuration now has a local test that initializes every enabled channel without sending alerts or contacting external services; email is included when its feature is enabled. Focused and full-workspace validation are pending. Project-wide 100% remains open.

CT source streaming now has a paused-time loopback test for an in-cycle tree-size request failure. It verifies the warning severity, retry outcome, absence of the local URL in logs, and bounded shutdown. The complete local workspace run passes all tests and measures 92.231978% line coverage (54,724/59,333); `src/ct_logs/streamer.rs` measures 77.906977% (268/344). Linux CI run `47537052517` on `a07866a0` measured 92.233664% (54,725/59,333) and passed the previous 92.19% gate. The Rust CI floor is raised to 92.23%; validation of the new floor is pending. Project-wide 100% remains open.

Multi-address protocol probing now tests the conclusive `not_supported` outcome with a loopback peer that accepts the connection and closes without a protocol response. This exercises the aggregate outcome mapping without relying on DNS or public services; focused validation is pending. Project-wide 100% remains open.

The focused protocol test passes, and LLVM confirms the `not_supported` mapping line executes; `src/protocols/tester/probing.rs` is now 374/436 covered lines (85.779817%). The complete local workspace run passes 4,647 main-crate tests plus enabled workspace targets and measures 92.235350% (54,726/59,333). Project-wide 100% remains open.

That loopback test now checks the same close-without-response outcome for SSLv2, SSLv3, TLS 1.0, and TLS 1.1. The full locked, all-features/all-targets LLVM run passes and measures 92.235350% (54,726/59,333); the expanded protocol cases share already-covered outcome mapping lines, so the total is unchanged. Formatting and diff checks pass. Project-wide 100% remains open.

`FallbackScsvTester::test` now has a loopback regression test for an unreachable target, asserting an inconclusive, non-vulnerable result and its user-facing detail. The focused test and full locked, all-features/all-targets LLVM suite pass (4,648 library tests discovered, 11 ignored); workspace line coverage remains 92.235350% (54,726/59,333) because the newly asserted lines were already covered by other paths. Formatting and diff checks pass. Project-wide 100% remains open.

The unknown revocation result test now checks its human-readable summary. The focused test passes, and a targeted LLVM report confirms `RevocationResult::summary`'s `Unknown` arm executes (line 262); the complete workspace coverage for this advancement will be measured by CI. Formatting and diff checks pass. Project-wide 100% remains open.

Client CA enumeration now tests an explicitly empty target IP list and asserts the safe inconclusive result without attempting a connection. The focused test and targeted LLVM report pass, confirming the early-return path executes; full-workspace CI coverage is pending. Formatting and diff checks pass. Project-wide 100% remains open.

The Opossum closed-target test now also exercises the public `test()` orchestration and asserts its inconclusive, non-vulnerable result. The focused test and targeted LLVM report pass, confirming both probe statuses flow through result construction; the latest full-workspace baseline is 92.235350% (54,726/59,333), and CI will measure this commit. Project-wide 100% remains open.

BEAST handshake-error classification now has table-driven coverage for each recoverable network marker, including platform-specific `errno=54`, and confirms an unrelated TLS alert remains `NotSupported`. The focused test and targeted LLVM report pass, covering the classifier's true and false outcomes. Full-workspace CI measurement is pending; project-wide 100% remains open.

The full locked, all-features/all-targets local LLVM run now passes 4,650 library tests (11 ignored) plus all enabled integration and benchmark targets, measuring 92.250518% line coverage (54,735/59,333), nine more covered lines than the prior full run. `src/protocols/client_cas.rs` measures 77.777778% (112/144), `src/vulnerabilities/opossum.rs` 76.158941% (115/151), and `src/vulnerabilities/beast.rs` 75.641026% (118/156). Formatting and diff checks pass. Linux CI measurement for this HEAD is pending; project-wide 100% remains open.

OCSP-to-CRL revocation fallback now tests loopback destinations in both AIA and CRL Distribution Points. The checker rejects both private destinations before network access, records both failed methods, and returns a diagnostic error result. The focused test and targeted LLVM report pass, including OCSP failure, CRL fallback failure, and unresolved-result paths; the latest full workspace baseline is 92.250518% (54,735/59,333). Full-workspace CI measurement for this advancement is pending; project-wide 100% remains open.

Client CA enumeration now also tests a failed XMPP STARTTLS connection to a reserved-and-released loopback port and asserts the inconclusive result without external traffic. The focused test and targeted LLVM report pass through the STARTTLS connect failure branch. Full-workspace CI measurement is pending; project-wide 100% remains open.

Fallback SCSV orchestration now tests the error path when multiple supported protocols require a probe but no socket address was resolved. The focused test and targeted LLVM report confirm the missing-address error propagates; the latest full locked, all-features/all-targets local run passed 4,652 library tests (11 ignored) plus enabled integration and benchmark targets at 92.285912% (54,756/59,333). Linux CI measurement for this advancement is pending; project-wide 100% remains open.

The single-scan workflow now has an end-to-end unit test for successful persistence through its configured store factory, verifying the returned stored scan ID. The focused test and targeted LLVM run pass; full-workspace coverage and CI measurement for this addition are pending. Project-wide 100% remains open.

Email alerts now test building a multipart message with multiple recipients. The focused test and targeted LLVM report pass, covering the production message builder and its plain-text and HTML alternatives without making an SMTP network call. Full-workspace coverage and CI measurement for this addition are pending; project-wide 100% remains open.

Client CA parsing now covers three malformed length boundaries: an oversized handshake body, an oversized signature-algorithm list, and a truncated CA-list length. The focused test passes, and LLVM confirms each failure branch; full-workspace coverage and CI measurement are pending. Project-wide 100% remains open.

Database persistence now has a regression test that forces a child-row insert failure and verifies the partially created scan is rolled back. The focused test and targeted LLVM run pass; full-workspace coverage and CI measurement for this advancement are pending. Project-wide 100% remains open.

Database persistence also tests failure of the compensating scan deletion: the original child-insert error is returned, the failed cleanup is logged with safe structured fields, and the partial scan is observable. The focused test and targeted LLVM run pass; full-workspace coverage and CI measurement are pending. Project-wide 100% remains open.

Linux CI run `47550068557` on `805c8946` passed the full workflow and measured 92.358384% Rust workspace line coverage (54,799/59,333), with 6,035/6,444 functions covered. The enforced coverage floor is raised from 92.23% to 92.35%, below the measured result. The full local locked, all-features/all-targets LLVM run also passed 4,657 library tests plus enabled integration and benchmark targets at 92.349957% (54,794/59,333). Project-wide 100% remains open.

Both `ScanResultsStore` adapters now have a focused SQLite contract test: `CipherRunDatabase` and `DatabasePool` persist through the shared interface into the same pool. The focused test and targeted LLVM report pass, confirming both forwarding implementations execute. The full locked, all-features/all-targets local LLVM run passes 4,648 library tests (11 ignored) plus all enabled integration, workspace-crate, and benchmark targets at 92.356699% line coverage (54,798/59,333), four more lines than the prior local full run. CI measurement for this commit is pending; project-wide 100% remains open.

The SCSV network probe now has a loopback test where the peer accepts the baseline, reads the fallback ClientHello, then stalls on the SCSV response. With real time, the probe reaches its 3-second response deadline, returns inconclusive, and emits the structured timeout event; the focused test and LLVM coverage run pass, and LLVM confirms the timeout arm executes. The full locked, all-features/all-targets LLVM run passes 4,649 library tests (11 ignored) plus all enabled integration, workspace-crate, and benchmark targets at 92.356699% line coverage (54,798/59,333), unchanged at the aggregate level. CI measurement for the corrected test commit is pending; project-wide 100% remains open.

PostgreSQL top-domain query tests now inject a numeric hostname value and verify both global and owner-scoped queries return their field-specific decode errors. The test passes against the configured PostgreSQL service, and a targeted LLVM run confirms both mapping paths execute. Full-workspace CI measurement for this addition is pending; project-wide 100% remains open.

Certificate inventory tests now verify both the text and JSON loaders reject files above the 10 MiB limit before changing an existing inventory. The focused test passes, and a targeted LLVM report confirms both guards execute; project-wide 100% remains open.

Both inventory loaders also have a missing-file regression test that verifies read failures leave the existing inventory untouched. The focused test passes, and a targeted LLVM report confirms both metadata-error paths execute; project-wide 100% remains open.

Inventory coverage now also checks bracketed IPv6 keys, legacy raw-key lookup/update/removal, applying default alert thresholds, clearing/default construction, interval overflow and date-range rejection, and malformed JSON without state loss. LLVM ran all 38 inventory tests successfully and reports 92.59% module line coverage (275/297); project-wide 100% remains open.

Inventory I/O tests exercise directory read/write failures and unknown canonical lookups while preserving existing state. Targeted LLVM verification confirms those paths execute; project-wide 100% remains open.

Monitored-domain validation now checks dotted IP literals before generic hostname validation, so the existing targeted rejection returns its actionable diagnostic instead of being shadowed by a generic error. The focused regression test passes, and targeted LLVM confirms the specific rejection branch executes. Project-wide 100% remains open.

The full locked workspace/all-features/all-targets LLVM run passes on `8be9d5a1` and measures 92.469621% Rust line coverage (54,865/59,333), up 67 covered lines from the prior full run. `src/monitor/inventory.rs` measured 92.59% in its 38-test focused LLVM run. Project-wide 100% remains open; CI for this commit is pending.

The full locked workspace/all-features/all-targets LLVM run passes on `6ddebd5a` and measures 92.499958% Rust line coverage (54,883/59,333), 18 more covered lines than `8be9d5a1`; 6,043/6,444 functions are covered. Project-wide 100% remains open; CI for this commit is pending.

After the DB configuration coverage tests, the full locked workspace/all-features/all-targets LLVM run passes on `5e5a2fb1` and measures 92.555576% Rust line coverage (54,916/59,333) and 6,052/6,444 functions; project-wide 100% remains open.

SQLite migration startup now has a focused regression for a missing migrations directory through a private path-injected entry point, without changing the production path or process cwd. All 11 migration tests pass; the isolated 39.21% report excludes workspace integration coverage and is not comparable to the global measurement. A new full-workspace measurement is pending.

The full locked workspace/all-features/all-targets LLVM run passes on `e982adb2` and measures 92.561008% Rust line coverage (54,922/59,336) and 6,054/6,446 functions. The added migration path regression raises covered lines by six; 100% remains open.

Certificate-phase integration coverage now exercises native TLS certificate extraction through a loopback rustls server and verifies the parsed SAN and stored analysis. All 21 focused phase tests pass; targeted LLVM coverage is 78.14% (168/215 lines), up from the full-run baseline of 73.95% (159/215). The next full workspace measurement is pending.

The full locked workspace/all-features/all-targets LLVM run passes on `a5caf415` and measures 92.574491% Rust line coverage (54,930/59,336) and 6,054/6,446 functions; the local TLS certificate-phase test adds eight covered lines globally. Project-wide 100% remains open.

BEAST probe configuration now has a focused STARTTLS builder test covering protocol, hostname, and server-mode preservation. All seven BEAST tests pass; targeted LLVM coverage is 82.69% (129/156), compared with 75.64% (118/156) in the preceding full-workspace report. A new global measurement is pending.

Custom DNS resolver health validation now has a loopback test for both reachable and connection-refused resolver addresses. The focused case passes with no external network dependency; its single-test LLVM percentage is not comparable, so the global effect awaits the next full-workspace run.

The full locked workspace/all-features/all-targets LLVM run passes on `f3302d21` and measures 92.619995% Rust line coverage (54,957/59,336) and 6,057/6,446 functions, 27 more covered lines than `a5caf415`. Project-wide 100% remains open.

Database configuration tests now cover each missing PostgreSQL connection field, SQLite memory/relative/missing paths, stable defaults, missing/malformed/oversized config files, example config creation, and invalid connection limits. All 19 focused tests pass; targeted LLVM coverage for `src/db/config.rs` is 94.02% (173/184 lines). Project-wide 100% remains open.

OCSP response validation now has a regression test that rejects trailing bytes in both the leaf and issuer DER inputs before trusting a signed status. All 32 OCSP tests pass; LLVM reports 70.97% line coverage (176/248) for `src/certificates/revocation/ocsp.rs`, unchanged because those checks share lines already exercised by existing tests. Project-wide 100% remains open.

CT leaf parsing now tests too-short leaves, unsupported leaf and entry types, and a short precertificate; the successful X.509 fixture also verifies DNS SAN extraction, with IP SANs reported separately in `ip_addresses`. All 16 focused parser tests pass, and targeted LLVM coverage is 86.59% (155/179 lines); project-wide 100% remains open.

The `JobQueue` default contract now has a backend fixture that verifies unsupported lease renewal returns `false`, retry handling dead-letters by default, and pruning returns zero. The full locked workspace/all-features/all-targets LLVM run passes with 4,684 main-crate unit tests discovered, plus workspace integration and benchmark targets. Coverage is 92.625051% lines (54,960/59,336) and 6,059/6,446 functions; `src/api/jobs/queue.rs` is 86.58% (271/313), up from 267/313. Project-wide 100% remains open.

Runtime API configuration persistence now tests that a failed write preserves its filesystem error and path diagnostic on all platforms, including macOS where the existing `/dev/full` failure test is unavailable. The focused LLVM test and the full locked workspace/all-features/all-targets run pass (4,674 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); line coverage is 92.630727% (54,968/59,341) and function coverage is 6,061/6,447. Project-wide 100% remains open.

CT statistics now exercise console reporting for empty and populated source snapshots, including both zero and nonzero tree progress. Tests also verify the safe fallback and no-op updates after a mutex is poisoned, elapsed-time reporting, and a positive processing rate after runtime has elapsed. The focused module suite passes (13 tests), and the full locked workspace/all-features/all-targets LLVM run passes (4,677 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); line coverage is 92.669486% (54,991/59,341) and function coverage is 6,062/6,447. Project-wide 100% remains open.

Policy updates now have a Unix regression test for a filesystem write failure after an existing policy is loaded. It verifies the API returns a generic internal error and preserves the original read-only file. The focused LLVM test and full locked workspace/all-features/all-targets run pass (4,678 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); line coverage is 92.672857% (54,993/59,341) and function coverage is 6,063/6,447. Project-wide 100% remains open.

`DatabaseCommand` now tests both the default `database.toml` path and an explicit database config path through the same selector used by database opening. The focused test and the full locked workspace/all-features/all-targets run pass (4,679 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); line coverage is 92.674665% (54,995/59,342) and function coverage is 6,065/6,448. Project-wide 100% remains open.

Persistence conversion tests now cover protocol and cipher mapping, every confirmed vulnerability severity, malformed certificate dates, missing fingerprints, and public-key size conversion boundaries. The full locked workspace/all-features/all-targets LLVM run passes (4,683 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); line coverage is 92.720164% (55,022/59,342), function coverage is 6,068/6,448, and `src/application/persistence.rs` reaches 100% line coverage (169/169) and 100% function coverage (20/20). Project-wide 100% remains open.

Scan export tests now cover empty export plans, complete Hello capture, append edge cases for empty and unterminated CSV files, explicit overwrites, and paths without filenames. The redundant non-CSV append rejection was removed from the writer because the shared precondition already rejects it. The full locked workspace/all-features/all-targets LLVM run passes (4,688 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); line coverage is 92.753013% (55,035/59,335), function coverage is 6,070/6,448, and `src/commands/scan_exporter.rs` measures 88.65% lines (289/326). Project-wide 100% remains open.

API state coverage now verifies empty principal IDs are ignored by scoped metrics and rejects job-retention values outside the supported duration range. The full locked workspace/all-features/all-targets LLVM run passes (4,690 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); line coverage is 92.768181% (55,044/59,335), function coverage is 6,071/6,448, and `src/api/state.rs` measures 90.08% lines (572/635). Project-wide 100% remains open.

PostgreSQL startup now uses PostgreSQL-compatible migrations instead of the SQLite `AUTOINCREMENT` schema, and migration rollback selects the matching backend directory. An isolated real-PostgreSQL test applies and reverts the schema and confirms invalid SQL is reported. The locked workspace/all-features/all-targets LLVM run passes (4,691 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); line coverage is 92.783957% (55,058/59,340), function coverage is 6,073/6,449, and `src/db/migrations.rs` measures 81.23% lines (212/261). Project-wide 100% remains open; CI measurement for this advancement is pending.

SQLite database operation tests now exercise error propagation for inserts, conflict inserts, execution, and optional-ID fetches against a missing table. The full locked workspace/all-features/all-targets LLVM run passes (4,692 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); line coverage is 92.800809% (55,068/59,340), function coverage is 6,076/6,449, and `src/db/connection.rs` measures 90.47% lines (503/556). Project-wide 100% remains open; CI measurement for this advancement is pending.

JARM now tests STARTTLS connection failure against a closed loopback port and verifies that the probe returns the inconclusive marker. The full locked workspace/all-features/all-targets LLVM run passes (4,693 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); line coverage is 92.817661% (55,078/59,340), function coverage is 6,076/6,449, and `src/fingerprint/jarm.rs` measures 82.04% lines (265/323). Project-wide 100% remains open; CI measurement for this advancement is pending.

CAA parser tests now reject invalid UTF-8 and records with missing or malformed fields, and cover host resolver output without CAA records. The query-failure observability test exercises the `check_with` error boundary and verifies the structured, redacted warning. The full locked workspace/all-features/all-targets LLVM run passes (4,705 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); line coverage is 92.824402% (55,082/59,340), function coverage is 6,077/6,449, and `src/certificates/caa.rs` measures 80.95% lines (170/210), up from 79.05% (166/210). Project-wide 100% remains open; CI measurement for this advancement is pending.

CAA analysis now verifies that records without `issue` or `issuewild` are reported as ineffective, and dig parsing skips blank lines. The full locked workspace/all-features/all-targets LLVM run passes (4,706 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); line coverage is 92.832828% (55,087/59,340), function coverage is 6,077/6,449, and `src/certificates/caa.rs` measures 83.33% lines (175/210), up from 80.95% (170/210). Project-wide 100% remains open; CI measurement for this advancement is pending.

CRL completion event tests now cover all five revocation outcomes and verify their structured outcome, duration, and expected severity. The full locked workspace/all-features/all-targets LLVM run passes (4,706 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); line coverage is 92.837883% (55,090/59,340), function coverage is 6,077/6,449, and `src/certificates/revocation/crl.rs` measures 88.11% lines (126/143), up from 86.01% (123/143). Project-wide 100% remains open; CI measurement for this advancement is pending.

TLS cipher probes now cover both a peer's protocol-level rejection and a locally unavailable cipher configuration, keeping remote rejection conclusive while local setup failure remains inconclusive. The full locked workspace/all-features/all-targets LLVM run passes (4,708 main-crate tests discovered, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); line coverage is 92.841254% (55,092/59,340), function coverage is 6,077/6,449, and `src/utils/network.rs` measures 87.43% lines (452/517), up from 87.04% (450/517). Project-wide 100% remains open; CI measurement for this advancement is pending.

OCSP AIA extraction now rejects certificates with duplicate Authority Information Access extensions instead of selecting an arbitrary responder. The full locked workspace/all-features/all-targets LLVM run passes (4,709 main-crate tests discovered, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); line coverage is 92.846309% (55,095/59,340), function coverage is 6,078/6,449, and `src/certificates/revocation/ocsp.rs` measures 72.18% lines (179/248), up from 70.97% (176/248). Project-wide 100% remains open; CI measurement for this advancement is pending.

OpenSSL `s_client` input-validation tests now cover invalid TLS option flags, XMPP hosts, and SNI names, verifying these inputs are rejected before launching the subprocess. The full locked workspace/all-features/all-targets LLVM run passes (4,709 main-crate tests discovered, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); line coverage is 92.859791% (55,103/59,340), function coverage is 6,080/6,449, and `src/external/openssl_client.rs` measures 85.32% lines (337/395), up from 84.30% (333/395). Project-wide 100% remains open; CI measurement for this advancement is pending.

OpenSSL `s_client` input-validation coverage now includes rejected TLS option flags, XMPP hosts, and SNI names, verifying these inputs are rejected before launching the subprocess. The full locked workspace/all-features/all-targets LLVM run passes (4,709 main-crate tests discovered, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); line coverage is 92.859791% (55,103/59,340), function coverage is 6,080/6,449, and `src/external/openssl_client.rs` measures 85.32% lines (337/395), up from 83.29% (329/395). Project-wide 100% remains open; CI measurement for this advancement is pending.

`OpenSslClient::default()` now has a regression test confirming it selects the `openssl` executable. The full locked workspace/all-features/all-targets LLVM run passes (4,710 main-crate tests discovered, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); line coverage is 92.864847% (55,106/59,340), function coverage is 6,081/6,449, and `src/external/openssl_client.rs` measures 86.08% lines (340/395). Project-wide 100% remains open; CI measurement for this advancement is pending.

Monitor expiry tests now verify that an already expired certificate does not emit an alert when every expiry threshold is disabled. The full locked workspace/all-features/all-targets LLVM run passes (4,710 main-crate tests discovered, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); line coverage is 92.871587% (55,110/59,340), and function coverage is 6,081/6,449. Project-wide 100% remains open; CI measurement for this advancement is pending.

CT source URL validation now tests a parseable `file:///...` URL without a network host and confirms it fails before DNS lookup. The full locked workspace/all-features/all-targets LLVM run passes (4,711 main-crate tests discovered, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); line coverage is 92.874958% (55,112/59,340), function coverage is 6,082/6,449, and `src/ct_logs/sources.rs` measures 76.77% lines (195/254), up from 75.98% (193/254). Project-wide 100% remains open; CI measurement for this advancement is pending.

CT source manager construction now verifies the public `Default` implementation yields an empty manager with no healthy sources. The full locked workspace/all-features/all-targets LLVM run passes (4,711 main-crate tests discovered, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); line coverage is 92.880013% (55,115/59,340), function coverage is 6,083/6,449, and `src/ct_logs/sources.rs` measures 77.95% lines (198/254). Project-wide 100% remains open; CI measurement for this advancement is pending.

Scanner construction now relies on its preceding request validation to guarantee a target, removing a duplicate unreachable error path while preserving the public missing-target error. The focused regression passes, as does the full locked workspace/all-features/all-targets LLVM run (4,711 main-crate tests discovered, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); line coverage is 92.884829% (55,116/59,338), function coverage is 6,083/6,448, and project-wide 100% remains open.

Multi-IP terminal output now has an end-to-end formatting test for every inconsistency detail variant, all recommendation categories, and aggregated ALPN, protocol, certificate, and session-resumption states. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,712 main-crate tests discovered, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); line coverage is 92.906738% (55,129/59,338), function coverage is 6,083/6,448, and `src/output/multi_ip_terminal.rs` measures 87.05% lines (289/332) with all 19 functions covered. Project-wide 100% remains open.

Output schema validation now covers every supported finding status, evidence type/range failures, and required evidence fields using the versioned 1.1 fixture. The focused schema suite (31 tests) and full locked workspace/all-features/all-targets LLVM run pass (4,715 main-crate tests discovered, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); `src/output/schema/validation.rs` reaches 100% lines/functions (347/347, 27/27), and global coverage is 92.984260% lines (55,175/59,338) and 94.385856% functions (6,086/6,448). Project-wide 100% remains open.

Multi-IP terminal rendering now exercises successful and failed per-IP scan rows, TLS 1.2/1.3 indicators, and the remaining grade-color categories. The focused renderer suite (12 tests) and full locked workspace/all-features/all-targets LLVM run pass (4,717 main-crate tests discovered, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); `src/output/multi_ip_terminal.rs` reaches 87.95% lines (292/332) with all 19 functions covered, and global coverage is 92.989315% lines (55,178/59,338) and 94.385856% functions (6,086/6,448). Project-wide 100% remains open.

The TLS 1.3 early-data replay probe now has a regression test for an unavailable endpoint, verifying it returns an inconclusive verdict rather than a clean result. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,707 main-crate tests passed, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); global coverage is 93.006168% lines (55,188/59,338) and 94.385856% functions (6,086/6,448). `src/vulnerabilities/early_data.rs` measures 85.43% lines (258/302); project-wide 100% remains open.

HTTP metrics middleware now verifies that a valid W3C `traceparent` survives a real request with the OpenTelemetry layer and that the raw header is not logged. The policy path helper test also covers both existing and missing files using an isolated temporary directory. Focused tests and the full locked workspace/all-features/all-targets LLVM run pass (4,708 main-crate tests passed, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); global coverage is 93.007853% lines (55,189/59,338) and 94.385856% functions (6,086/6,448). `src/api/routes/policies.rs` measures 90.74% lines (147/162) and 94.74% functions (18/19); project-wide 100% remains open.

Multi-IP TLS 1.3 early-data probing now verifies that an unreachable address keeps the overall verdict inconclusive even when another address rejects 0-RTT. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,709 main-crate tests passed, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); global coverage remains 93.006168% lines (55,188/59,338) and 94.385856% functions (6,086/6,448). Project-wide 100% remains open.

Retry classification now has direct coverage for “network down”, “network unreachable”, “host unreachable”, “no route to host”, and a non-network error. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,710 main-crate tests passed, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); global line coverage remains 93.006168% (55,188/59,338), with project-wide 100% still open.

Compliance terminal reporting now derives the omitted passed-requirement count with saturating arithmetic while preserving the existing “... and N more” output. The renderer test passes, and `src/compliance/reporter.rs` measures 100% line and function coverage (278/278, 10/10). The full locked workspace/all-features/all-targets LLVM run passes (4,710 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); global coverage is 93.007853% lines (55,189/59,338) and 94.386727% functions (6,087/6,449). Project-wide 100% remains open.

CT statistics snapshots now preserve their previous elapsed-time value when no start time exists, and the processing-rate calculation returns zero when elapsed time is zero. Existing elapsed-runtime tests exercise both updated paths, and `src/ct_logs/stats.rs` measures 100% line and function coverage (138/138, 16/16). The full locked workspace/all-features/all-targets LLVM run passes (4,710 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); global coverage is 93.011577% lines (55,194/59,341) and 94.388467% functions (6,089/6,451). Project-wide 100% remains open.

Policy JSON formatting now preserves serialization failures as `TlsError::SerializationError` instead of reclassifying them as parse errors. The existing JSON formatter test and full locked workspace/all-features/all-targets LLVM run pass (4,710 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); `src/policy/mod.rs` measures 100% line and function coverage (186/186, 8/8), while global coverage is 93.014712% lines (55,194/59,339) and 94.403101% functions (6,089/6,450). Project-wide 100% remains open.

Cipher-set and ALPN comparison now use the existing multi-entry invariant directly instead of retaining redundant optional branches. The 15 focused inconsistency tests and full locked workspace/all-features/all-targets LLVM run pass (4,710 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); `src/scanner/inconsistency.rs` measures 100% line and function coverage (380/380, 22/22), and global coverage is 93.018553% lines (55,200/59,343) and 94.403101% functions (6,089/6,450). Project-wide 100% remains open.

Strict revocation-chain tests now cover fail-fast behavior and the propagation of malformed-certificate errors in both hard-fail and soft-fail modes. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,711 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); `src/certificates/revocation_strict.rs` measures 100% line and function coverage (103/103, 21/21), while global coverage is 93.025294% lines (55,204/59,343) and 94.403101% functions (6,089/6,450). Project-wide 100% remains open.

Client CertificateRequest parsing now has explicit coverage for truncated signature-algorithm sections. DER length parsing also uses the validated in-bounds range directly, removing a redundant fallible lookup whose error path could not occur after the preceding bounds check. The focused parser test and full locked workspace/all-features/all-targets LLVM run pass (4,711 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); `src/protocols/client_cas/parser.rs` measures 100% line, function, and region coverage, and global coverage is 93.035052% lines (55,207/59,340) and 94.417739% functions (6,089/6,449). Project-wide 100% remains open.

Cipher policy evaluation now rejects an unknown minimum-strength threshold instead of silently treating it as no strength requirement; the normal policy parser already validates these values, and the evaluator now also fails closed when called directly. Tests cover invalid thresholds and a valid policy with no violations. The focused tests and full locked workspace/all-features/all-targets LLVM run pass (4,713 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); `src/policy/rules/cipher.rs` measures 91.37% lines (127/139), and global coverage is 93.039009% lines (55,214/59,345) and 94.417739% functions (6,089/6,449). Project-wide 100% remains open.

DROWN export-cipher probes now verify that short SSLv2 responses and refused connections produce an inconclusive result. The focused loopback test and full locked workspace/all-features/all-targets LLVM run pass (4,714 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); `src/vulnerabilities/drown.rs` measures 88.37% lines (114/129), and global coverage is 93.045749% lines (55,218/59,345) and 94.417739% functions (6,089/6,449). Project-wide 100% remains open.

DROWN now also covers a peer that accepts the SSLv2 probe but sends no response before the read timeout, confirming this path returns `Inconclusive`. The focused loopback test and full locked workspace/all-features/all-targets LLVM run pass (4,715 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); `src/vulnerabilities/drown.rs` measures 89.15% lines (115/129), and global coverage remains 93.045749% lines (55,218/59,345) and 94.417739% functions (6,089/6,449). Project-wide 100% remains open.

JA3S tests now select Fastly, CloudFront, HAProxy, and nginx independently, and cover both `sticky` and `persist` session-cookie indicators. The focused classification test and full locked workspace/all-features/all-targets LLVM run pass (4,716 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); `src/fingerprint/ja3s.rs` measures 93.66% lines (266/284), and global coverage is 93.054175% lines (55,223/59,345) and 94.417739% functions (6,089/6,449). Project-wide 100% remains open.

JA3S load-balancer classification now verifies that an existing fingerprint match retains precedence when HAProxy headers are also present. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,716 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); `src/fingerprint/ja3s.rs` measures 94.01% lines (267/284), and global coverage is 93.055860% lines (55,224/59,345) and 94.417739% functions (6,089/6,449). Project-wide 100% remains open.

Protocol feature detection now verifies the all-IP path when every address refuses the connection; the result remains unknown after exhausting the address list. The focused loopback test and full locked workspace/all-features/all-targets LLVM run pass (4,717 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); `src/protocols/tester/feature_detection.rs` measures 90.95% lines (191/210), and global coverage is 93.057545% lines (55,225/59,345) and 94.417739% functions (6,089/6,449). Project-wide 100% remains open.

DROWN response handling now slices the byte count returned by the bounded SSLv2 reader directly, removing two redundant fallible range lookups while preserving the reader's record-size checks. Existing DROWN loopback tests and the full locked workspace/all-features/all-targets LLVM run pass (4,717 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); `src/vulnerabilities/drown.rs` measures 100% line, function, and region coverage (123/123, 17/17, 120/120), while global coverage is 93.066954% lines (55,225/59,339) and 94.447030% functions (6,089/6,447). Project-wide 100% remains open.

JA3S capture now has an integration-style phase test proving a missing optional signature database produces warnings while preserving the fingerprint and omitting an unrequested raw ServerHello. The full locked workspace/all-features/all-targets LLVM run passes (4,718 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); `src/scanner/phases/fingerprint_phase.rs` measures 100% line and function coverage (144/144, 19/19), while global coverage is 93.080436% lines (55,233/59,339) and 94.447030% functions (6,089/6,447). Project-wide 100% remains open.

TLS feature-detection tests now exercise the bounded-record rejection path when a record length would exceed the reader's allocation limit. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,718 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); `src/protocols/tester/feature_detection.rs` measures 97.22% lines (210/216), while global coverage is 93.082121% lines (55,234/59,339) and 94.447030% functions (6,089/6,447). Project-wide 100% remains open.

Policy storage now tests the modification-time filesystem-error mapping through a private conversion helper, verifying the API response remains generic and does not expose OS error text. The focused unit test and full locked workspace/all-features/all-targets LLVM run pass (4,719 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); `src/api/routes/policy_storage.rs` measures 100% line and function coverage (170/170, 26/26), while global coverage is 93.089212% lines (55,241/59,342) and 94.463400% functions (6,091/6,448). Project-wide 100% remains open.

Runtime API configuration now tests the `sync_all()` error mapping through a private helper, confirming the filesystem path is retained in the returned error. The focused unit test and full locked workspace/all-features/all-targets LLVM run pass (4,720 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); `src/api/config.rs` measures 98.59% lines (491/498), while global coverage is 93.092931% lines (55,246/59,345) and 94.479764% functions (6,093/6,449). Project-wide 100% remains open.

All-IP session-resumption detection now has a regression test for a directly constructed target with an invalid hostname, confirming it skips the unusable address and returns unknown results. The focused unit test and full locked workspace/all-features/all-targets LLVM run pass (4,721 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); `src/protocols/tester/feature_detection.rs` measures 97.69% lines (211/216), while global coverage is 93.097986% lines (55,249/59,345) and 94.479764% functions (6,093/6,449). Project-wide 100% remains open.

Database configuration loading now tests the read failure that occurs after filesystem metadata succeeds by passing a directory as the config file. The focused unit test and full locked workspace/all-features/all-targets LLVM run pass (4,721 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); `src/db/config.rs` measures 94.57% lines (174/184), while global coverage is 93.099671% lines (55,250/59,345) and 94.495271% functions (6,094/6,449). Project-wide 100% remains open.

Protocol feature detection now has a loopback SMTP test that completes STARTTLS successfully before returning a TLS alert, covering the negotiated path through an inconclusive ServerHello result. The focused unit test and full locked workspace/all-features/all-targets LLVM run pass (4,722 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); `src/protocols/tester/feature_detection.rs` measures 98.15% lines (212/216), while global coverage is 93.099671% lines (55,250/59,345) and 94.495271% functions (6,094/6,449). Project-wide 100% remains open.

MX resolver tests now cover the case where neither `dig` nor `nslookup` is available, alongside successful dig lookup and fallback behavior. The parser also no longer carries two branches contradicted by its preceding non-empty/marker checks. Focused MX tests and the full locked workspace/all-features/all-targets LLVM run pass (4,722 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); `src/utils/mx.rs` measures 98.69% lines (452/458), while global coverage is 93.107864% lines (55,253/59,343) and 94.495271% functions (6,094/6,449). Project-wide 100% remains open.

Webhook HTTP client construction now has a regression test for propagating `reqwest::ClientBuilder` failures. The focused test and the full locked workspace/all-features/all-targets LLVM run pass (4,725 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); `src/security/webhook.rs` measures 99.34% lines (150/151), while global coverage is 93.12% lines (55,264/59,347). Project-wide 100% remains open.

The structured `retry.error.classified` debug event now uses the same single-line macro form as the other retry events, so LLVM counts the already tested event fields as covered source lines. The focused event test and full locked workspace/all-features/all-targets LLVM run pass (4,725 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); `src/utils/retry.rs` measures 93.17% lines (150/161), and global coverage is 93.13% lines (55,262/59,340), with 4,078 uncovered lines remaining. Project-wide 100% remains open.

The tested `mass_scan.target.failed` event now uses a single-line logging macro invocation so LLVM counts its fields as covered. Its lifecycle test and the full locked workspace/all-features/all-targets LLVM run pass (4,725 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); `src/scanner/mass/progress.rs` measures 100% lines (44/44), and global coverage is 93.14% lines (55,262/59,332), with 4,070 uncovered lines remaining. Project-wide 100% remains open.

Example API config serialization now goes through a small helper with a test for serializer failures, covering the generated configuration error mapping. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,726 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); `src/api/config.rs` measures 99.20% lines (496/500), while global coverage is 93.14% lines (55,266/59,334), with 4,068 uncovered lines remaining. Project-wide 100% remains open.

Already exercised Anycast success, partial-failure, and DNS events now use single-line tracing invocations so LLVM attributes the complete structured events to their executed source lines. All 34 Anycast tests and the full locked workspace/all-features/all-targets LLVM run pass (4,726 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); `src/utils/anycast/mod.rs` measures 85.86% lines (164/191), while global coverage is 93.20% lines (55,266/59,297), with 4,031 uncovered lines remaining. Project-wide 100% remains open.

Already exercised TLS_FALLBACK_SCSV baseline, response, and empty-response events now use single-line tracing invocations so LLVM attributes their structured fields to the executed event. All 55 SCSV tests and the full locked workspace/all-features/all-targets LLVM run pass (4,726 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); `src/protocols/fallback_scsv/network.rs` measures 71.13% lines (138/194), while global coverage is 93.23% lines (55,267/59,282), with 4,015 uncovered lines remaining. Project-wide 100% remains open.

The monitored-configuration failure event now uses a single-line tracing invocation so LLVM attributes its tested structured fields to the executed event. The monitoring observability integration tests and full locked workspace/all-features/all-targets LLVM run pass (4,726 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); `src/monitor/config.rs` measures 96.80% lines (242/250), while global coverage is 93.24% lines (55,267/59,275), with 4,008 uncovered lines remaining. Project-wide 100% remains open.

The tested STARTTLS-only CLI failure event now uses a single-line tracing invocation so LLVM attributes its fields to the executed error event. The operation-specific CLI test and full locked workspace/all-features/all-targets LLVM run pass (4,726 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); `src/main.rs` measures 85.24% lines (231/271), while global coverage is 93.25% lines (55,267/59,269), with 4,002 uncovered lines remaining. Project-wide 100% remains open.

Already exercised ROBOT response-divergence events now use single-line tracing invocations, preserving the existing length-only, weak-oracle, borderline, and noise outcomes while letting LLVM count their structured fields. The ROBOT tests and full locked workspace/all-features/all-targets LLVM run pass (4,726 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); `src/vulnerabilities/robot/oracle_analysis.rs` measures 97.10% lines (67/69), while global coverage is 93.28% lines (55,266/59,245), with 3,979 uncovered lines remaining. Project-wide 100% remains open.

Tested alert delivery success and failure events now use single-line tracing invocations so LLVM attributes their structured fields to the exercised paths. The alert-delivery integration tests and full locked workspace/all-features/all-targets LLVM run pass (4,726 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); `src/monitor/alerts/mod.rs` measures 89.64% lines (372/415), while global coverage is 93.31% lines (55,266/59,231), with 3,965 uncovered lines remaining. Project-wide 100% remains open.

The exercised CT log entry-fetch event now uses a single-line tracing invocation so LLVM attributes its context fields to the executed fetch path. The CT streamer tests and full locked workspace/all-features/all-targets LLVM run pass (4,726 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); `src/ct_logs/streamer.rs` measures 79.53% lines (268/337), while global coverage is 93.32% lines (55,267/59,224), with 3,957 uncovered lines remaining. Project-wide 100% remains open.

Exercised ALPN negotiated and not-negotiated events now use single-line tracing invocations so LLVM attributes their structured fields to those test paths. The ALPN tests and full locked workspace/all-features/all-targets LLVM run pass (4,726 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); `src/protocols/alpn.rs` measures 85.51% lines (236/276), while global coverage is 93.33% lines (55,266/59,213), with 3,947 uncovered lines remaining. Project-wide 100% remains open.

Tested scanner target-initialization and pre-handshake-capture failures now use single-line tracing invocations so LLVM associates their safe diagnostic fields with the exercised paths. Scanner service tests and the full locked workspace/all-features/all-targets LLVM run pass (4,726 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); `src/scanner/service.rs` measures 87.56% lines (345/394), while global coverage is 93.35% lines (55,267/59,201), with 3,934 uncovered lines remaining. Project-wide 100% remains open.

Tested scan-phase failures and protocol-probe outcomes now use single-line tracing invocations so LLVM associates their fields with the exercised paths. The scanner-phase and protocol-probing tests and full locked workspace/all-features/all-targets LLVM run pass (4,726 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); `src/scanner/phases/mod.rs` measures 91.03% lines (132/145), `src/protocols/tester/probing.rs` measures 89.05% (374/420), and global coverage is 93.39% lines (55,267/59,179), with 3,912 uncovered lines remaining. Project-wide 100% remains open.

Tested OpenSSL version/cipher command failures and subprocess termination failures now use single-line tracing invocations so LLVM associates their diagnostic fields with the exercised paths. The OpenSSL client tests and full locked workspace/all-features/all-targets LLVM run pass (4,726 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); `src/external/openssl_client.rs` measures 90.19% lines (340/377), while global coverage is 93.42% lines (55,266/59,161), with 3,895 uncovered lines remaining. Project-wide 100% remains open.

Tested CAA lookup failures and fail-closed invalid cipher policy patterns now use single-line tracing invocations so LLVM attributes their event fields to the exercised paths. CAA and cipher-policy tests and the full locked workspace/all-features/all-targets LLVM run pass (4,726 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); `src/certificates/caa.rs` measures 85.78% lines (175/204), `src/policy/rules/cipher.rs` measures 99.49% (196/197), and global coverage is 93.44% lines (55,267/59,145), with 3,878 uncovered lines remaining. Project-wide 100% remains open.

Tested monitor target-validation failures and partial mass-scan completion now use single-line tracing invocations so LLVM associates their fields with exercised error paths. Both focused logging tests and the full locked workspace/all-features/all-targets LLVM run pass (4,726 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); `src/monitor/daemon.rs` measures 84.32% lines (355/421), `src/commands/mass_scan.rs` measures 87.50% (126/144), and global coverage is 93.46% lines (55,266/59,133), with 3,867 uncovered lines remaining. Project-wide 100% remains open.

115 already exercised structured tracing events across 43 modules now keep each event on one source line, allowing LLVM to count their field expressions with the executed event. Formatting checks and the full locked workspace/all-features/all-targets LLVM run pass (4,726 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); global coverage is 94.16% lines (55,267/58,692), with 3,425 uncovered lines remaining. Project-wide 100% remains open.

Scan section view tests now exercise empty-result behavior for primary TLS, feature, fingerprint, and export views; `src/application/scan_execution/section_views.rs` measures 100% (135/135). The full locked workspace/all-features/all-targets LLVM run passes (4,727 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); global coverage is 94.20% lines (55,289/58,692), with 3,403 uncovered lines remaining. Project-wide 100% remains open.

Reverse PTR parser tests now cover valid trailing-dot normalization and invalid `localhost` answers. The full locked workspace/all-features/all-targets LLVM run passes (4,728 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); it measures 94.20% lines (55,288/58,692), with 3,404 uncovered lines remaining. This test expansion did not increase the workspace line percentage, and project-wide 100% remains open.

Cipher policy tests now exercise the allowed-cipher path when a prohibited pattern does not match; `src/policy/rules/cipher.rs` measures 100% line coverage (197/197). The full locked workspace/all-features/all-targets LLVM run passes (4,729 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); global coverage is 94.20% lines (55,289/58,692), with 3,403 uncovered lines remaining. Project-wide 100% remains open.

Database command coverage now includes execution when no optional history operation is configured; `src/commands/database.rs` measures 100% line coverage (86/86). The full locked workspace/all-features/all-targets LLVM run passes (4,730 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); global coverage is 94.21% lines (55,291/58,692), with 3,401 uncovered lines remaining. Project-wide 100% remains open.

ROBOT response analysis now covers the one-byte noise outcome and removes the unreachable zero-length fallback for a pair of distinct response patterns; `src/vulnerabilities/robot/oracle_analysis.rs` measures 100% line coverage (67/67). The full locked workspace/all-features/all-targets LLVM run passes (4,730 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); global coverage is 94.21% lines (55,291/58,690), with 3,399 uncovered lines remaining. Project-wide 100% remains open.

Revocation HTTP validation now has a deterministic test for propagating HTTP client construction failures after public address validation. The full locked workspace/all-features/all-targets LLVM run passes (4,731 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); global coverage remains 94.21% lines (55,306/58,705), with 3,399 uncovered lines remaining. Project-wide 100% remains open.

Session-resumption aggregation now tests that probing stops after both session-ID caching and ticket support are observed. The full locked workspace/all-features/all-targets LLVM run passes (4,732 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); global coverage measures 94.21% lines (55,325/58,725), with 3,400 uncovered lines remaining. Project-wide 100% remains open.

Protocol feature detection now exercises the no-socket-address error path. Its module measures 99.57% line coverage (232/233). The full locked workspace/all-features/all-targets LLVM run passes (4,733 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); global coverage measures 94.21% lines (55,326/58,725), with 3,399 uncovered lines remaining. Project-wide 100% remains open.

WebSocket tests now force send-task panics in both global and scan-specific handlers and verify their structured join-error events. `src/api/ws/progress.rs` improves from 66.06% (144/218) to 68.81% (150/218). The full locked workspace/all-features/all-targets LLVM run passes (4,734 main-crate tests, 11 ignored, plus enabled integration, workspace-crate, and benchmark targets); global coverage is 94.22% lines (55,332/58,725), with 3,393 uncovered lines remaining. Project-wide 100% remains open.

WebSocket task-join error events now keep structured fields on the executed macro line, so LLVM attributes exercised panic diagnostics consistently. The focused panic test and full locked workspace/all-features/all-targets LLVM run pass; `src/api/ws/progress.rs` measures 76.00% lines (152/200), and global coverage is 94.25% (55,334/58,707), with 3,373 uncovered lines remaining. Project-wide 100% remains open.

DNS resolver construction now isolates its documented public-server fallback, with a deterministic test proving the fallback resolver builds without system DNS configuration. The focused test and full locked workspace/all-features/all-targets LLVM run pass; `src/utils/network.rs` improves from 87.43% (454/519) to 89.79% (466/519), and global coverage reaches 94.28% (55,348/58,709), with 3,361 uncovered lines remaining. Project-wide 100% remains open.

DNS cache-miss result handling now has deterministic coverage for successful resolution and caching, empty answers, resolver errors, and SSRF rejection without network access. The focused test and full locked workspace/all-features/all-targets LLVM run pass; `src/utils/network.rs` measures 91.48% (483/528), and global coverage is 94.29% (55,365/58,718), with 3,353 uncovered lines remaining. Project-wide 100% remains open.

`test_connection` now also exercises its retry-configured path against a loopback listener. The focused test and full locked workspace/all-features/all-targets LLVM run pass; `src/utils/network.rs` measures 91.67% (484/528), and global coverage is 94.29% (55,366/58,718), with 3,352 uncovered lines remaining. Project-wide 100% remains open.

Persisted queue recovery now tests expiry deletion, re-queuing and persisting interrupted jobs, preserving recent terminal jobs, and propagation of storage failures. The focused persistence tests and full locked workspace/all-features/all-targets LLVM run pass; `src/api/jobs/queue.rs` measures 93.79% (272/290), and global coverage is 94.29% (55,367/58,718), with 3,351 uncovered lines remaining. Project-wide 100% remains open.

SQLite connection-string tests now exercise Windows drive-path formatting on every host, and PostgreSQL configuration tests verify empty passwords do not emit the embedded-password warning. The focused database configuration tests (21) and full locked workspace/all-features/all-targets LLVM coverage run pass (4,752 main-crate tests plus workspace, integration, and benchmark targets); global coverage is 94.30% lines (55,373/58,721), with 3,348 uncovered lines remaining. Project-wide 100% remains open.

Preferred compliance-pattern warnings now use a single-line structured tracing event, so the existing redaction test's execution is attributed to the whole event by LLVM. The focused event test, formatting check, and full locked workspace/all-features/all-targets LLVM run pass (4,752 main-crate tests plus workspace, integration, and benchmark targets); `src/compliance/rule.rs` no longer has uncovered lines, and global coverage is 94.30% (55,372/58,716), with 3,344 uncovered lines remaining. Project-wide 100% remains open.

API proxy tests now verify that an invalid `X-Forwarded-For` value from a trusted proxy falls back to the verified peer address. The focused middleware tests (3) and full locked workspace/all-features/all-targets LLVM run pass (4,752 main-crate tests plus workspace, integration, and benchmark targets); project-wide line coverage remains 94.30% (55,372/58,716), so this branch-path test did not change the line-coverage total and the 100% goal remains open.

Job ETA calculation now isolates checked arithmetic and tests synthetic elapsed values for multiplication overflow, integer conversion limits, and Chrono duration limits. The focused ETA test, formatting check, and full locked workspace/all-features/all-targets LLVM run pass (4,754 main-crate tests plus workspace, integration, and benchmark targets); `src/api/jobs/queue.rs` measures 98.94% line coverage (281/284), and global coverage is 94.33% (55,381/58,710), with 3,329 uncovered lines remaining. Project-wide 100% remains open.

Persisted-job recovery now expresses optional storage deletion and re-queue persistence through `Option<Result>::transpose`, preserving error propagation while LLVM attributes the already-tested success and failure paths without uncovered block-closure lines. Both focused recovery tests and the full locked workspace/all-features/all-targets LLVM run pass (4,754 main-crate tests plus workspace, integration, and benchmark targets); `src/api/jobs/queue.rs` measures 99.65% line coverage (285/286), and global coverage is 94.33% (55,385/58,712), with 3,327 uncovered lines remaining. Project-wide 100% remains open.

JA3S database loading now shares one JSON parsing path for embedded and file-based signatures, with a regression test for loading the embedded database. The focused JA3S tests (17) and full locked workspace/all-features/all-targets LLVM run pass (4,754 main-crate tests plus workspace, integration, and benchmark targets); `src/fingerprint/ja3s.rs` measures 97.30% line coverage (252/259), and global coverage is 94.34% (55,388/58,711), with 3,323 uncovered lines remaining. Project-wide 100% remains open.

JA3S cipher-name formatting now has a deterministic test for cipher-database initialization failure, without changing the global cached database. The focused JA3S tests (18) and full locked workspace/all-features/all-targets LLVM run pass (4,756 main-crate tests plus workspace, integration, and benchmark targets); `src/fingerprint/ja3s.rs` improves to 97.74% line coverage (259/265), while global coverage remains 94.34% (55,394/58,717) with 3,323 uncovered lines. Project-wide 100% remains open.

Reverse PTR lookup and forward A/AAAA validation now exercise DNS transport failures against a closed loopback nameserver with a bounded 10 ms retry policy. The focused error-path test and full locked workspace/all-features/all-targets LLVM run pass (4,746 main-crate tests, 11 ignored, plus enabled integration and benchmark targets); global line coverage is 94.34% (55,395/58,717), with 3,322 uncovered lines remaining. Project-wide 100% remains open.

The tested TLS_FALLBACK_SCSV no-lower-protocol warning now uses a single-line structured event, allowing LLVM to attribute its executed fields. Its focused outcome test and full locked workspace/all-features/all-targets LLVM run pass (4,746 main-crate tests, 11 ignored, plus enabled integration and benchmark targets); `src/protocols/fallback_scsv/orchestration.rs` improves from 95.16% (118/124) to 99.19% (123/124), and global line coverage reaches 94.35% (55,395/58,712), with 3,317 uncovered lines remaining. Project-wide 100% remains open.

The tested per-protocol cipher-probe failure warning now uses a single-line structured event, so the existing isolation test covers its event fields. The focused failure-path test and full locked workspace/all-features/all-targets LLVM run pass (4,746 main-crate tests, 11 ignored, plus enabled integration and benchmark targets); `src/scanner/phases/cipher_phase.rs` improves from 91.76% (78/85) to 98.73% (78/79), and global line coverage reaches 94.36% (55,395/58,706), with 3,311 uncovered lines remaining. Project-wide 100% remains open.

The tested parallel scan-task failure event now uses one structured macro line, preserving the existing panic classification and secret/target redaction assertions while making its fields attributable to the test. The focused panic-path test and full locked workspace/all-features/all-targets LLVM run pass (4,746 main-crate tests, 11 ignored, plus enabled integration and benchmark targets); `src/scanner/mass.rs` improves from 91.07% (316/347) to 93.49% (316/338), and global line coverage reaches 94.37% (55,394/58,697), with 3,303 uncovered lines remaining. Project-wide 100% remains open.

Scan workflow success and unexpected-error events now use single-line structured macros, and a regression test verifies that unexpected failures emit `ERROR` with stable safe fields while omitting raw error details. The focused workflow suite (8 tests) and full locked workspace/all-features/all-targets LLVM run pass (4,747 main-crate tests, 11 ignored, plus enabled integration and benchmark targets); `src/application/use_cases/scan_workflow.rs` improves from 81.10% (103/127) to 88.89% (104/117), and global line coverage reaches 94.39% (55,396/58,687), with 3,291 uncovered lines remaining. Project-wide 100% remains open.

Parallel scan-task cancellation now has deterministic coverage for the cancelled error classification, redacted failure event, and progress callback. The focused cancellation test and full locked workspace/all-features/all-targets LLVM run pass (4,748 main-crate tests, 11 ignored, plus enabled integration and benchmark targets); `src/scanner/mass.rs` improves to 94.08% (318/338), and global line coverage reaches 94.40% (55,398/58,687), with 3,289 uncovered lines remaining. Project-wide 100% remains open.

Cipher tester configuration now has a deterministic test for disabling retries. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,760 main-crate tests plus enabled integration and benchmark targets); `src/scanner/phases/cipher_phase.rs` reaches 100% line coverage (79/79). The global report remains 94.40% (55,398/58,687), so project-wide 100% remains open.

Fallback SCSV protocol discovery now verifies that a matching TLS 1.0 ServerHello is retained as a supported protocol. The focused loopback test, formatting check, and full locked workspace/all-features/all-targets LLVM run pass (4,761 main-crate tests plus enabled integration and benchmark targets); `src/protocols/fallback_scsv/orchestration.rs` reaches 100% line coverage (124/124), and global coverage is 94.40% (55,399/58,687), with 3,288 lines uncovered. Project-wide 100% remains open.

HSTS domain-normalization tests now cover malformed HTTP(S) prefixes and raw path/query stripping. The focused test, formatting check, and full locked workspace/all-features/all-targets LLVM run pass (4,761 main-crate tests plus enabled integration and benchmark targets); `src/http/hsts_preload.rs` improves from 95.74% (225/235) to 97.02% (228/235), and global line coverage is 94.40% (55,403/58,687), with 3,284 lines uncovered. Project-wide 100% remains open.

HSTS preload tests now also cover oversized API responses, poisoned cache-write locks, and deterministic rate-limit waiting. All three focused tests, the formatting check, and the full locked workspace/all-features/all-targets LLVM run pass (4,761 main-crate tests plus enabled integration and benchmark targets); `src/http/hsts_preload.rs` improves to 98.72% (232/235), and global line coverage reaches 94.41% (55,406/58,687), with 3,281 lines uncovered. Project-wide 100% remains open.

Scan creation now verifies that an otherwise valid webhook is rejected when no signing secret is configured. The focused route test, formatting check, and full locked workspace/all-features/all-targets LLVM run pass (4,762 main-crate tests plus enabled integration and benchmark targets); `src/api/routes/scans.rs` measures 91.74% line coverage (211/230), and global coverage reaches 94.41% (55,407/58,687), with 3,280 lines uncovered. Project-wide 100% remains open.

CT log parser tests now cover malformed DER for both X.509 certificates and precertificate TBS entries. The focused test, formatting check, and full locked workspace/all-features/all-targets LLVM run pass (4,752 main-crate tests, 11 ignored, plus enabled integration and workspace targets); global coverage is 94.42% (55,412/58,687), with 3,275 lines uncovered. Project-wide 100% remains open.

CT log streaming now tests the empty-batch retry and shutdown path against a loopback source. The focused test, formatting check, and full locked workspace/all-features/all-targets LLVM run pass (4,753 main-crate tests, 11 ignored, plus enabled integration and workspace targets); global coverage is 94.42% (55,413/58,687), with 3,274 lines uncovered. Project-wide 100% remains open.

The exercised `ct_log.entries.empty` warning now keeps its structured fields on one source line, matching the existing test that validates the event. The focused test, formatting check, and full locked workspace/all-features/all-targets LLVM run pass (4,752 main-crate tests, 11 ignored, plus enabled integration and workspace targets); global line coverage is 94.43% (55,412/58,681), with 3,269 lines uncovered. Project-wide 100% remains open.

The exercised CT output-task panic event now keeps its structured fields on one source line, matching the existing panic-path test. The focused test, formatting check, and full locked workspace/all-features/all-targets LLVM run pass (4,752 main-crate tests, 11 ignored, plus enabled integration and workspace targets); global line coverage is 94.44% (55,412/58,672), with 3,260 lines uncovered. Project-wide 100% remains open.

Client simulator tests now cover missing summary details, result success checks, the QUIC configuration rejection, STARTTLS server mode, ChaCha20 cipher naming, and empty, invalid, and all hexadecimal protocol preferences. The focused simulator suite (23 tests), formatting check, and full locked workspace/all-features/all-targets LLVM run pass (4,756 main-crate tests, 11 ignored, plus enabled integration and workspace targets); global line coverage is 94.48% (55,431/58,672), with 3,241 lines uncovered. Project-wide 100% remains open.

Certificate metadata extraction now compares public-key and signature OIDs directly, fixing RSA/ECDSA certificates previously reported as unknown. Exact metadata tests cover RSA/SHA-256, ECDSA P-256/SHA-256, ECDSA P-384/SHA-384, and Ed25519; the focused simulator suite (25 tests), formatting check, and full locked workspace/all-features/all-targets LLVM run pass (4,758 main-crate tests, 11 ignored, plus enabled integration and workspace targets). Global line coverage is 94.49% (55,444/58,676), with 3,232 lines uncovered. Project-wide 100% remains open.

The HSTS preload rate-limit test now waits for the simulated interval to finish and verifies the request timestamp is updated, instead of canceling the pending wait. The focused test, formatting check, and full locked workspace/all-features/all-targets LLVM run pass (4,758 main-crate tests, 11 ignored, plus enabled integration and workspace targets). The run measures 94.4935% workspace line coverage (55,445/58,676), with 3,231 lines uncovered; project-wide 100% remains open.

HTTP security-header tests now exercise the async HSTS preload validation-failure path without network access, confirm it is returned as an `Error` preload status, and verify other header findings are retained. The focused test, formatting check, and full locked workspace/all-features/all-targets LLVM run pass (4,759 main-crate tests, 11 ignored, plus enabled integration and workspace targets). Workspace line coverage is 94.5088% (55,454/58,676), with 3,222 lines uncovered; project-wide 100% remains open.

HSTS preload status conversion is now a pure helper with tests for both successful API results and validation failures. Header checks also cover the no-HSTS path and medium severity when three browsers omit a domain. The full locked workspace/all-features/all-targets LLVM run passes (4,761 main-crate tests, 11 ignored, plus enabled integration and workspace targets); `src/http/headers.rs` measures 98.86% line coverage (435/440), and workspace coverage is 94.5211% (55,465/58,680), with 3,215 lines uncovered. Project-wide 100% remains open.

JA3S tests now check every SSL/TLS version label and every server-type display value, including legacy SSL versions and TLS 1.0/1.1. The focused JA3S suite (19 tests), formatting check, and full locked workspace/all-features/all-targets LLVM run pass (4,762 main-crate tests, 11 ignored, plus enabled integration and workspace targets). `src/fingerprint/ja3s.rs` measures 98.87% line coverage (262/265); workspace coverage is 94.5262% (55,468/58,680), with 3,212 lines uncovered. Project-wide 100% remains open.

CRL distribution-point extraction now has a fail-closed test for duplicate CRL Distribution Points extensions. The focused test, formatting check, and full locked workspace/all-features/all-targets LLVM run pass (4,763 main-crate tests, 11 ignored, plus enabled integration and workspace targets). `src/certificates/revocation/crl.rs` measures 96.99% line coverage (129/133); workspace coverage is 94.5314% (55,471/58,680), with 3,209 lines uncovered. Project-wide 100% remains open.

CRL extraction also tests a valid distribution point with no distribution-point name, which must not produce a download URL. The focused test, formatting check, and full locked workspace/all-features/all-targets LLVM run pass (4,764 main-crate tests, 11 ignored, plus enabled integration and workspace targets). `src/certificates/revocation/crl.rs` measures 97.74% line coverage (130/133); workspace coverage is 94.5331% (55,472/58,680), with 3,208 lines uncovered. Project-wide 100% remains open.

CRL download orchestration now has a deterministic test seam for URL validation, allowing the successful wrapper path to be tested with the existing signed loopback responder while production still uses the real SSRF-safe validator. The focused test, formatting check, and full locked workspace/all-features/all-targets LLVM run pass (4,764 main-crate tests, 11 ignored, plus enabled integration and workspace targets). `src/certificates/revocation/crl.rs` measures 99.34% line coverage (150/151); workspace coverage is 94.5381% (55,492/58,698), with 3,206 lines uncovered. Project-wide 100% remains open.

The standalone worker's `main` entry point now has an in-process test for the expected missing-configuration startup failure, including logger initialization, terminal failure, and shutdown. Its full workspace/all-features/all-targets LLVM run passes (4,764 main-crate tests, 11 ignored, plus all enabled integration and workspace targets); `crates/cipherrun-worker/src/main.rs` reaches 100% line coverage (39/39), and workspace coverage is 94.5433% (55,495/58,698), with 3,203 lines uncovered. Project-wide 100% remains open.

Feature-detection tests now include a ServerHello with a truncated handshake-length field and run the parse-failure diagnostic with DEBUG enabled. The focused test, formatting check, and full locked workspace/all-features/all-targets LLVM run pass (4,764 main-crate tests, 11 ignored, plus enabled integration and workspace targets). The workspace measures 94.5433% line coverage (55,495/58,698) and 90.2935% region coverage (53,554/59,311); 3,203 source lines remain uncovered. `src/protocols/tester/feature_detection.rs` is 232/233 lines (14/225 regions missed), so this test adds parser and diagnostic-path evidence without changing its line-coverage percentage. Project-wide 100% remains open.

XML output tests now exercise a certificate with absent optional metadata, covering the serializer's omission branches while preserving empty subject serialization. The focused test, formatting check, and full locked workspace/all-features/all-targets LLVM run pass (4,764 main-crate tests, 11 ignored, plus enabled integration and workspace targets). Workspace line coverage is 94.5620% (55,506/58,698) and region coverage is 90.3121% (53,565/59,311); 3,192 source lines remain uncovered. Project-wide 100% remains open.

XML output tests also cover an analyzed but empty certificate chain, so `src/output/xml.rs` now has 100% line coverage (332/332). The focused test, formatting check, and full locked workspace/all-features/all-targets LLVM run pass (4,764 main-crate tests, 11 ignored, plus enabled integration and workspace targets). Workspace coverage remains 94.5620% (55,506/58,698 lines), with 3,192 lines uncovered; project-wide 100% remains open.

JA3S tests now cover Cloudflare and Akamai headers when a signature has already selected a CDN, and AWS load-balancer headers when a signature has already selected a load balancer. This preserves the signature-derived provider while exercising the fallback guards; `src/fingerprint/ja3s.rs` reaches 100% line coverage (265/265). The focused test, formatting check, and full locked workspace/all-features/all-targets LLVM run pass (4,764 main-crate tests, 11 ignored, plus enabled integration and workspace targets). Workspace line coverage is 94.5671% (55,509/58,698), region coverage is 90.3171% (53,568/59,311), and 3,189 lines remain uncovered. Project-wide 100% remains open.

HSTS rate-limit coverage now checks both a recent request that must wait and an expired interval that should proceed without sleeping. LLVM confirms the previously missed rate-limit branch executes. The focused test, formatting check, and full locked workspace/all-features/all-targets LLVM run pass (4,764 main-crate tests, 11 ignored, plus enabled integration and workspace targets). Workspace line coverage is 94.5688% (55,510/58,698), region coverage is 90.3188% (53,569/59,311), and 3,188 lines remain uncovered. Project-wide 100% remains open.

CRL expiration checking now handles the optional `nextUpdate` value through a tested helper: a missing timestamp does not mark the CRL expired, while a past timestamp is rejected. This covers the missing-timestamp path and brings `src/certificates/revocation/crl.rs` to 100% line coverage (153/153). The focused test, formatting check, and full locked workspace/all-features/all-targets LLVM run pass (4,765 main-crate tests, 11 ignored, plus enabled integration and workspace targets). Workspace line coverage is 94.5724% (55,514/58,700), region coverage is 90.3227% (53,574/59,314), and 3,186 lines remain uncovered. Project-wide 100% remains open.

HSTS HTTP client construction now reports a deterministic builder failure through the existing safe error message, tested with invalid TLS configuration. `src/http/hsts_preload.rs` reaches 100% line coverage (237/237). The focused test, formatting check, and full locked workspace/all-features/all-targets LLVM run pass (4,766 main-crate tests, 11 ignored, plus enabled integration and workspace targets). Workspace line coverage is 94.5743% (55,517/58,702), region coverage is 90.3249% (53,578/59,317), and 3,185 lines remain uncovered. Project-wide 100% remains open.

A loopback TLS 1.0 server now verifies the public BEAST vulnerability check detects a negotiated CBC cipher and returns a conclusive vulnerable result. This exercises the successful protocol-probe and cipher-enumeration path without external network access. The focused test, formatting check, and full locked workspace/all-features/all-targets LLVM run pass (4,767 main-crate tests, 11 ignored, plus enabled integration and workspace targets). Workspace line coverage is 94.5964% (55,530/58,702), region coverage is 90.3502% (53,593/59,317), and 3,172 lines remain uncovered. Project-wide 100% remains open.

BEAST coverage now includes malformed legacy TLS responses on a TCP-reachable endpoint, verifying the result stays inconclusive when protocol support cannot be determined. The local TLS 1.0 CBC fixture also explicitly clears OpenSSL's `NO_TLSV1` option so it works with OpenSSL 4.1.1 defaults. Both focused tests, formatting, and the full locked workspace/all-features/all-targets LLVM run pass; workspace coverage is 94.5998% (55,532/58,702 lines), 90.3518% (53,594/59,317 regions), and 94.8409% (6,140/6,474 functions), with 3,170 lines uncovered. Project-wide 100% remains open.

Trend detail lookups now exercise the PostgreSQL query branches for vulnerabilities, protocols, and ciphers using an isolated temporary schema. The loopback BEAST TLS fixture handles concurrent cipher-enumeration handshakes and joins its worker threads before cleanup. The focused BEAST module (35 tests), focused PostgreSQL test, formatting, and full locked workspace/all-features/all-targets LLVM run pass (4,769 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace coverage is 94.6356% (55,553/58,702 lines), 90.3670% (53,603/59,317 regions), and 94.8409% (6,140/6,474 functions), with 3,149 lines uncovered. Project-wide 100% remains open.

Session-resumption coverage now includes a local TLS 1.2 server that exercises the session-ID reuse loop across five reconnections, in addition to the existing TLS 1.3 and unreachable-target tests. The focused test, formatting, and full locked workspace/all-features/all-targets LLVM run pass (4,770 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace coverage is 94.6663% (55,571/58,702 lines), 90.3990% (53,622/59,317 regions), and 94.8409% (6,140/6,474 functions), with 3,131 lines uncovered. Project-wide 100% remains open.

GREASE now has a loopback end-to-end report test that runs its baseline handshake, all four GREASE probes, and recommendation generation against a local TLS server. The focused test, formatting, and full locked workspace/all-features/all-targets LLVM run pass (4,771 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace coverage is 94.7293% (55,608/58,702 lines), 90.4547% (53,655/59,317 regions), and 94.8718% (6,142/6,474 functions), with 3,094 lines uncovered. Project-wide 100% remains open.

Winshock now has a local TLS 1.2 fixture that negotiates a cipher recognized by the Schannel detector, then exercises the complete malformed-handshake probe and handled-alert result through the public test path. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,772 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). `src/vulnerabilities/winshock.rs` covers 107/128 lines; workspace coverage is 94.7344% (55,611/58,702 lines), 90.4614% (53,659/59,317 regions), and 94.8718% (6,142/6,474 functions), with 3,091 lines uncovered. Project-wide 100% remains open.

JARM's local public-API integration fixture now asserts the structured `complete` outcome event for all ten successful probes, alongside the existing partial and inconclusive event tests. The full locked workspace/all-features/all-targets LLVM run passes (4,772 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets); workspace line coverage is 94.7327% (55,610/58,702), region coverage is 90.4597% (53,658/59,317), and function coverage is 94.8718% (6,142/6,474), with 3,092 lines uncovered. `src/fingerprint/jarm.rs` remains at 265/323 covered lines; project-wide 100% remains open.

Winshock's malformed-handshake test now also covers a server that closes the TCP connection cleanly after receiving the probe, verifying that outcome remains `Handled`. Focused coverage and the full locked workspace/all-features/all-targets LLVM run pass (4,773 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). `src/vulnerabilities/winshock.rs` covers 108/128 lines; workspace coverage is 94.7344% (55,611/58,702 lines), 90.4614% (53,659/59,317 regions), and 94.8718% (6,142/6,474 functions), with 3,091 lines uncovered. Project-wide 100% remains open.

Winshock's malformed-handshake path now also has a loopback test where the peer closes after ClientHello without sending ServerHello; the detector returns `Inconclusive`. The focused test, formatting, and full locked workspace/all-features/all-targets LLVM run pass (4,774 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). `src/vulnerabilities/winshock.rs` covers 109/128 lines; workspace coverage is 94.7361% (55,612/58,702 lines), 90.4631% (53,660/59,317 regions), and 94.8718% (6,142/6,474 functions), with 3,090 lines uncovered. Project-wide 100% remains open.

SQLite migration tests now cover a read-only database rejecting creation of `_sqlx_migrations` and verify the returned database error context. The focused test, formatting, and full locked workspace/all-features/all-targets LLVM run pass (4,775 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). `src/db/migrations.rs` covers 216/261 lines; workspace coverage is 94.7395% (55,614/58,702 lines), 90.4698% (53,664/59,317 regions), and 94.8872% (6,143/6,474 functions), with 3,088 lines uncovered. Project-wide 100% remains open.

Winshock's STARTTLS builder now has a test confirming it preserves protocol, hostname, and server-mode configuration. The focused test, formatting, and full locked workspace/all-features/all-targets LLVM run pass (4,776 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). `src/vulnerabilities/winshock.rs` covers 120/128 lines; workspace coverage is 94.7566% (55,624/58,702 lines), 90.4783% (53,669/59,317 regions), and 94.9027% (6,144/6,474 functions), with 3,078 lines uncovered. Project-wide 100% remains open.

Winshock's malformed-handshake connection-refusal path now has a focused loopback test that verifies it remains inconclusive. The focused test, formatting, and full locked workspace/all-features/all-targets LLVM run pass (4,777 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). `src/vulnerabilities/winshock.rs` covers 121/128 lines; workspace coverage is 94.7583% (55,625/58,702 lines), 90.4800% (53,670/59,317 regions), and 94.9027% (6,144/6,474 functions), with 3,077 lines uncovered. Project-wide 100% remains open.

CLI scan accessor tests now exercise the validated STARTTLS protocol and the suite, vulnerability, protocol, and retry configuration accessors. The focused test, formatting, and full locked workspace/all-features/all-targets LLVM run pass (4,778 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace coverage is 94.7634% (55,628/58,702 lines), 90.4868% (53,673/59,317 regions), and 94.9181% (6,145/6,474 functions), with 3,074 lines uncovered. Project-wide 100% remains open.

API state now has an in-profile lifecycle test covering in-memory state initialization, request/auth-failure counters, executor startup, and graceful background-task shutdown. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,779 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). `src/api/state.rs` measures 624/676 lines; this test adds no new covered source lines because those paths were already exercised elsewhere. Workspace coverage remains 94.7634% (55,628/58,702 lines), 90.4868% (53,673/59,317 regions), and 94.9181% (6,145/6,474 functions), with 3,074 lines uncovered. Project-wide 100% remains open.

CLI validation tests now verify the specific errors for incompatible multi-IP, scan-all-IPs, parallel, STARTTLS, proxy/resolver, API, and output options. The focused test, formatting, and full locked workspace/all-features/all-targets LLVM run pass (4,780 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). `src/cli/mod.rs` measures 362/382 lines; workspace coverage is 94.8128% (55,657/58,702 lines), 90.5440% (53,708/59,317 regions), and 94.9336% (6,146/6,474 functions), with 3,045 lines uncovered. Project-wide 100% remains open.

JARM response-reading tests now cover initial timeout/would-block errors, recoverable failures after partial response bytes, and propagation of a non-recoverable reader error. The parser also uses offsets only after the enclosing TLS lengths establish their bounds, removing redundant checks while preserving truncated-record errors. The focused JARM suite (25 tests), formatting, and full locked workspace/all-features/all-targets LLVM run pass (4,781 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). `src/fingerprint/jarm.rs` measures 262/298 lines; workspace coverage is 94.8481% (55,654/58,677 lines), 90.5683% (53,707/59,300 regions), and 94.9328% (6,145/6,473 functions), with 3,023 lines uncovered. Project-wide 100% remains open.

CT streamer shutdown handling now has deterministic tests for both successful signal receipt and signal-listener failure. They verify the shutdown flag and safe structured events, including redaction of the underlying error. The focused test, formatting, and full locked workspace/all-features/all-targets LLVM run pass (4,785 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). `src/ct_logs/streamer.rs` measures 278/322 lines; the verified run enforcing `--fail-under-lines 94.86` reports 94.8636% workspace coverage (55,665/58,679 lines), 90.59% (53,722/59,303 regions), and 94.95% (6,147/6,474 functions), with 3,014 lines uncovered. A prior full run covered three additional lines in asynchronous code; this record uses the repeated run's conservative measurement. Project-wide 100% remains open.

PostgreSQL connection tests now capture the structured `database.pool.connected` event and confirm it omits connection credentials. A private parser for PostgreSQL connect options makes the malformed-options error deterministic to test. The full locked workspace/all-features/all-targets LLVM run passes with `--fail-under-lines 94.86` (4,786 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). `src/db/connection.rs` measures 512/559 lines; workspace coverage is 94.8741% (55,674/58,682 lines), 90.5947% (53,729/59,307 regions), and 94.9660% (6,150/6,476 functions), with 3,008 lines uncovered. Project-wide 100% remains open.

API state tests now cover progress subscriptions, webhook-secret file read failures, and job-storage initialization errors. The full locked workspace/all-features/all-targets LLVM run passes with `--fail-under-lines 94.86` (4,789 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). `src/api/state.rs` measures 580/624 lines; workspace coverage is 94.8877% (55,682/58,682 lines), 90.6082% (53,737/59,307 regions), and 94.9969% (6,152/6,476 functions), with 3,000 lines uncovered. Project-wide 100% remains open.

Certificate-phase tests now exercise additional-CA path rejection and OCSP stapling analysis without external network access, and cover the phase's `Default` implementation. The focused certificate-phase suite (24 tests), formatting, and full locked workspace/all-features/all-targets LLVM run pass (4,803 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). `src/scanner/phases/certificate_phase.rs` measures 195/215 lines; workspace coverage is 94.94% (55,714/58,682 lines), 90.67% (53,771/59,307 regions), and 95.04% (6,155/6,476 functions), with 2,968 lines uncovered. Project-wide 100% remains open.

API server tests now exercise the Swagger OpenAPI route and TLS listener address accessor. The focused server suite (19 tests), formatting, and the repeated full locked workspace/all-features/all-targets LLVM run pass (4,794 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). `src/api/server.rs` measures 302/343 lines; workspace coverage is 94.95% (55,719/58,682 lines), 90.68% (53,777/59,307 regions), and 95.06% (6,156/6,476 functions), with 2,963 lines uncovered. One prior full run had an isolated BEAST/TLS 1.0 local-server test failure; the test passed when rerun alone and in the successful complete run. Project-wide 100% remains open.

Delegated-credential role tests now verify the distinct RFC 9345 context strings for server and client signatures. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,795 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). `src/certificates/advanced.rs` measures 695/741 lines; workspace coverage is 94.95% (55,720/58,682 lines), 90.68% (53,778/59,307 regions), and 95.06% (6,156/6,476 functions), with 2,962 lines uncovered. Project-wide 100% remains open.

DROWN adapter tests now exercise a confirmed local SSLv2 ServerHello and a rejected SSLv2 probe, checking vulnerability severity and inconclusive status. The focused cases and full locked workspace/all-features/all-targets LLVM run pass (4,797 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). `src/vulnerabilities/tester/checks.rs` measures 547/592 lines; workspace coverage is 94.96% (55,722/58,682 lines), 90.68% (53,780/59,307 regions), and 95.06% (6,156/6,476 functions), with 2,960 lines uncovered. Project-wide 100% remains open.

Certificate parser tests include RFC822 email names, verifying they remain excluded from the DNS/IP SAN output, and duplicate SAN, key-usage, and extended-key-usage rejection paths. Both focused tests pass; project-wide coverage remains open pending the next full LLVM run.

The full locked workspace/all-features/all-targets LLVM run passes after these parser cases (4,798 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). `src/certificates/parser/parsing.rs` measures 258/293 lines; workspace coverage is 94.97% (55,731/58,682 lines), 90.70% (53,792/59,307 regions), and 95.11% (6,159/6,476 functions), with 2,951 lines uncovered. Project-wide 100% remains open.

The WebSocket progress integration tests also flood a scan-specific broadcast channel and verify that a lagged stream tells the client to reconnect/poll and then closes. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,798 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). The lag path was already covered by other tests, so the global result remains 94.97% (55,731/58,682 lines), with 2,951 lines uncovered. Project-wide 100% remains open.

Database migration coverage includes PostgreSQL migrator-construction failure for malformed filenames. The non-UTF-8 filename fixture remains Linux-only because macOS filesystems reject such paths. The full locked workspace/all-features/all-targets LLVM run passes after these migration tests (4,798 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). `src/db/migrations.rs` measures 220/261 lines; workspace coverage is 94.98% (55,735/58,682 lines), 90.71% (53,796/59,307 regions), and 95.12% (6,160/6,476 functions), with 2,947 lines uncovered. Project-wide 100% remains open.

Certificate parser tests now cover the unknown signature-algorithm OID fallback using a valid certificate whose matching signature OIDs are replaced with a same-length unknown OID. The focused test and formatting check pass; project-wide coverage will be updated after the next full LLVM run.

Protocol probing tests exercise local UDP QUIC version-negotiation exchanges over IPv4 and IPv6 and assert that the emitted probe packets are classified as supported. The IPv6 test also verifies the inconclusive result if IPv6 loopback is unavailable. Focused tests and formatting pass; workspace coverage will be measured in the next full LLVM run.

The unknown signature-algorithm case now executes the parser's numeric OID fallback. The full locked workspace/all-features/all-targets LLVM run passes (4,800 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). `src/certificates/parser/parsing.rs` measures 259/293 lines; workspace coverage is 94.98% (55,736/58,682 lines), 90.71% (53,797/59,307 regions), and 95.14% (6,161/6,476 functions), with 2,946 lines uncovered. Project-wide 100% remains open.

IPv4 and IPv6 QUIC probe tests pass in the full locked workspace/all-features/all-targets LLVM run (4,801 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). `src/protocols/tester/probing.rs` measures 375/420 lines; workspace coverage is 94.98% (55,737/58,682 lines), 90.71% (53,799/59,307 regions), and 95.14% (6,161/6,476 functions), with 2,945 lines uncovered. Project-wide 100% remains open.

Certificate retrieval now has a focused test that connects to a local TCP listener, supplies invalid mTLS material, and verifies the connector configuration error is returned before the TLS handshake. The focused test and formatting pass; global coverage will be measured in the next full run.

Certificate parser validation now exercises malformed key-usage and extended-key-usage extensions. EKU mapping uses a single ordered field table, preserving output order and avoiding seven duplicated branches; parser tests and formatting pass. Global coverage will be recorded after the next full LLVM run.

Certificate-chain retrieval now has a loopback TLS test that sends 101 certificate entries and verifies the configured maximum of 100 is enforced. Key-usage mapping also uses an ordered field table; focused chain and extension tests pass. Global coverage will be recorded after the next full LLVM run.

Peer-certificate extraction now uses one tested `Option`-to-error path instead of two redundant checks. Its focused missing-certificate test passes; global coverage will be measured in the next full LLVM run.

Leaf-certificate extraction now consumes the retrieved chain instead of cloning the leaf and its DER bytes. Focused tests cover both empty and populated chains; formatting passes. Global coverage will be measured in the next full LLVM run.

Certificate parser line coverage now measures 100% (283/283 lines) after the peer-certificate and leaf-extraction cases. The full locked workspace/all-features/all-targets LLVM run passes (4,805 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace coverage is 95.04% (55,761/58,672 lines), 90.74% (53,804/59,293 regions), and 95.17% (6,169/6,482 functions), with 2,911 lines uncovered. Project-wide 100% remains open.

WebSocket tests now induce a zero-interval send-task panic and verify the task boundary emits a structured `websocket.send_task.failed` event with `error_code=panic`. The focused test and formatting pass; global coverage will be measured in the next full LLVM run.

That WebSocket panic test and the full locked workspace/all-features/all-targets LLVM run pass (4,806 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). The test confirms the event but does not reduce line misses: `src/api/ws/progress.rs` remains 152/200 lines, and workspace coverage remains 95.04% (55,760/58,672 lines), 90.74% (53,803/59,293 regions), and 95.17% (6,169/6,482 functions), with 2,912 lines uncovered. Project-wide 100% remains open.

Early Data tests now cover invalid TLS server names and inconclusive TLS 1.3 handshakes during max-early-data detection, using a local target. Both focused tests and formatting pass; global coverage will be updated by the next full LLVM run.

Those Early Data tests pass in the full locked workspace/all-features/all-targets LLVM run (4,808 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). The module remains 272/318 lines; workspace coverage is 95.04% (55,761/58,672 lines), 90.74% (53,804/59,293 regions), and 95.17% (6,169/6,482 functions), with 2,911 lines uncovered. Project-wide 100% remains open.

Scan-history limit validation now covers oversized limits for both global and owner-scoped SQLite queries. The full locked workspace/all-features/all-targets LLVM run passes (4,808 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace coverage is 95.04% (55,761/58,672 lines), 90.74% (53,805/59,293 regions), and 95.17% (6,169/6,482 functions), with 2,911 lines uncovered. Project-wide 100% remains open.

API example configuration tests now verify failure on non-serializable config before file creation and preservation of an existing token file. The focused set passes (9 tests), and the full locked workspace/all-features/all-targets LLVM run passes (4,810 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). `src/api/config.rs` remains 498/502 lines; workspace coverage is 95.04% (55,763/58,674 lines), 90.75% (53,810/59,296 regions), and 95.17% (6,170/6,483 functions), with 2,911 lines uncovered. Project-wide 100% remains open.

Persistent queue initialization now has a test for propagating an initial `load_all_jobs()` failure. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,811 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace coverage is 95.04% (55,764/58,674 lines), 90.75% (53,811/59,296 regions), and 95.17% (6,170/6,483 functions), with 2,910 lines uncovered. Project-wide 100% remains open.

SQLite database operation tests now assert the error contracts for global and owner-scoped top-domain queries when the backing table is missing. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,811 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). This adds explicit assertions without changing measured coverage: `src/db/connection.rs` remains 512/559 lines and workspace coverage remains 95.04% (55,764/58,674 lines), with 2,910 lines uncovered. Project-wide 100% remains open.

PostgreSQL aggregate-query tests now exercise invalid `infinity` timestamps for global and owner-scoped `last_scan` decoding. The focused PostgreSQL test and full locked workspace/all-features/all-targets LLVM run pass (4,811 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). `src/db/connection.rs` now measures 525/559 lines; workspace coverage is 95.06% (55,777/58,674 lines), 90.76% (53,819/59,296 regions), and 95.20% (6,172/6,483 functions), with 2,897 lines uncovered. Project-wide 100% remains open.

Scanner construction tests now cover invalid separate mTLS certificate/key files and a missing combined mTLS bundle. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,812 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). `src/scanner/service.rs` now measures 354/390 lines; workspace coverage is 95.08% (55,786/58,674 lines), 90.78% (53,826/59,296 regions), and 95.20% (6,172/6,483 functions), with 2,888 lines uncovered. Project-wide 100% remains open.

The revocation HTTP authority parser now checks an unterminated bracketed IPv6 host. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,812 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). This assertion does not change measured coverage: `src/certificates/revocation/http.rs` remains 141/142 lines and workspace coverage remains 95.08% (55,786/58,674 lines), with 2,888 lines uncovered. Project-wide 100% remains open.

Background shutdown tests now verify structured diagnostics for both cancelled and panicked tasks and confirm the remaining task is joined. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,812 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). LLVM coverage remains unchanged at 95.08% (55,786/58,674 lines), with 2,888 lines uncovered; `src/api/state.rs` remains 580/624 lines. Project-wide 100% remains open.

Background shutdown severity and error-code selection now occurs before the tracing macro, allowing LLVM to account for both panic and cancellation branches while preserving the structured event fields. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,812 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). `src/api/state.rs` measures 586/621 lines, and the initial queue-storage error coverage brings `src/api/jobs/queue.rs` to 286/286 lines. Workspace coverage is 95.09% (55,791/58,671 lines), 90.79% (53,831/59,293 regions), and 95.20% (6,172/6,483 functions), with 2,880 lines uncovered. Project-wide 100% remains open.

The oversized-chain test passes in the full locked workspace/all-features/all-targets LLVM run (4,803 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). `src/certificates/parser/parsing.rs` measures 277/285 lines; workspace coverage is 95.03% (55,755/58,674 lines), 90.73% (53,799/59,293 regions), and 95.14% (6,165/6,480 functions), with 2,919 lines uncovered. Project-wide 100% remains open.

The full locked workspace/all-features/all-targets LLVM run passes after the EKU refactor and malformed-extension cases (4,802 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). `src/certificates/parser/parsing.rs` measures 267/285 lines; workspace coverage is 95.01% (55,745/58,674 lines), 90.73% (53,799/59,296 regions), and 95.14% (6,163/6,478 functions), with 2,929 lines uncovered. Project-wide 100% remains open.

Trend detail-query tests now exercise missing-table failures for vulnerability, protocol, and cipher lookups and verify their operation-specific database error context. The focused test passes, and the full locked workspace/all-features/all-targets LLVM run passes (4,813 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Coverage is 95.09% (55,792/58,671 lines), 90.79% (53,832/59,293 regions), and 95.20% (6,172/6,483 functions), with 2,879 lines uncovered. Project-wide 100% remains open.

GREASE recommendation tests now cover the baseline-only outcome, which has no direct GREASE result or issues and therefore must not emit a tolerance recommendation. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,814 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Coverage is 95.09% (55,793/58,671 lines), 90.79% (53,833/59,293 regions), and 95.20% (6,172/6,483 functions), with 2,878 lines uncovered. Project-wide 100% remains open.

CAA completion logging now selects the `records_found` or `no_records` outcome before invoking the tracing macro, preserving the structured event while allowing LLVM to account for both branches exercised by existing tests. The focused empty/authorized-record test and the full locked workspace/all-features/all-targets LLVM run pass (4,814 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Coverage is 95.10% (55,795/58,671 lines), 90.79% (53,835/59,293 regions), and 95.20% (6,172/6,483 functions), with 2,876 lines uncovered. Project-wide 100% remains open.

Connectivity completion telemetry and CRIME compression classification now compute conditional outcomes before the tracing macros; a loopback test verifies the successful connectivity event, while existing CRIME tests exercise enabled and disabled compression. The focused tests and full locked workspace/all-features/all-targets LLVM run pass (4,815 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Coverage is 95.11% (55,801/58,671 lines), 90.80% (53,841/59,293 regions), and 95.20% (6,172/6,483 functions), with 2,870 lines uncovered. Project-wide 100% remains open.

Vulnerability-test summary logging now computes its `success` or `partial` outcome before the tracing macro; the existing structured-event test verifies both outcomes and their counts. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,815 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Coverage is 95.11% (55,804/58,671 lines), 90.81% (53,844/59,293 regions), and 95.20% (6,172/6,483 functions), with 2,867 lines uncovered. Project-wide 100% remains open.

JARM completion telemetry now computes its complete/partial/inconclusive outcome before the tracing macro. Existing unit and local integration tests verify all three outcomes. They pass alongside the full locked workspace/all-features/all-targets LLVM run (4,815 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Coverage is 95.12% (55,809/58,671 lines), 90.82% (53,849/59,293 regions), and 95.20% (6,172/6,483 functions), with 2,862 lines uncovered. Project-wide 100% remains open.

TLS_FALLBACK_SCSV per-address completion telemetry now computes its inconclusive, vulnerable, protected, or unsupported outcome before the tracing macro; the existing tests exercise the relevant classifications. The focused tests and full locked workspace/all-features/all-targets LLVM run pass (4,815 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Coverage is 95.13% (55,820/58,677 lines), 90.83% (53,860/59,295 regions), and 95.20% (6,172/6,483 functions), with 2,857 lines uncovered. Project-wide 100% remains open.

Scan-job completion telemetry now computes failed/completed persistence outcomes before the tracing macros; existing tests exercise success and persistence failure. The focused tests and full locked workspace/all-features/all-targets LLVM run pass (4,815 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). LLVM reports 95.12% (55,815/58,677 lines), 90.83% (53,855/59,295 regions), and 95.20% (6,172/6,483 functions), with 2,862 lines uncovered. The line miss count is unchanged; four fewer regions are missed. Project-wide 100% remains open.

Webhook credential validation now tests both a nonempty username and a password with an empty username, covering both sides of the short-circuit check. The focused security test and full locked workspace/all-features/all-targets LLVM run pass (4,815 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace coverage is 95.13% (55,821/58,677 lines), 90.84% (53,861/59,295 regions), and 95.20% (6,172/6,483 functions), with 2,856 lines uncovered. Project-wide 100% remains open.

Feature-detection tests now assert that heartbeat and secure-renegotiation wrappers propagate `NoSocketAddresses` from the shared ServerHello fetch path. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,815 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). The feature-detection module improves by two missed regions (14 to 12); global coverage is 95.13% (55,820/58,677 lines), 90.84% (53,862/59,295 regions), and 95.20% (6,172/6,483 functions), with 2,857 lines uncovered. Project-wide 100% remains open.

The ServerHello payload parser now reads its three-byte length directly after the existing slice bounds check, removing an impossible `try_into()` failure path. The existing malformed-header test covers the bounds failure, and it passes with the full locked workspace/all-features/all-targets LLVM run (4,815 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). The module's missed regions fall from 12 to 11. The latest global report is 95.13% (55,821/58,677 lines), 90.84% (53,865/59,296 regions), and 95.20% (6,172/6,483 functions), with 2,856 lines uncovered. Project-wide 100% remains open.

DROWN SSLv2 record reading now has an explicit empty-buffer test that verifies it returns zero without consuming stream data. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,816 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). The added case does not change the aggregate line count: coverage remains 95.13% (55,821/58,677 lines), with 2,856 lines uncovered. Project-wide 100% remains open.

Revocation URL credential validation now tests a password with an empty username as well as a username/password pair. The focused security test and full locked workspace/all-features/all-targets LLVM run pass (4,816 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). The module's aggregate LLVM counts remain unchanged at 141/142 lines; workspace coverage remains 95.13% (55,821/58,677 lines), with 2,856 lines uncovered. Project-wide 100% remains open.

Monitor config serialization now maps and tests TOML serializer failures through a generic helper; the existing save path still writes the same pretty TOML and maps filesystem errors separately. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,817 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). `monitor/config.rs` improves from 8 to 5 missed lines and from 14 to 11 missed regions. Global coverage is 95.14% (55,826/58,679 lines), 90.85% (53,871/59,299 regions), and 95.22% (6,174/6,484 functions), with 2,853 lines uncovered. Project-wide 100% remains open.

GREASE baseline TLS handshake outcome handling is now isolated and tested for success, TLS failure, and timeout without a real-time delay. The production path uses the same helper with its existing 10-second limit; error mapping and timeout duration are preserved. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,818 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). The latest report is 95.14% (55,835/58,686 lines), 90.85% (53,877/59,305 regions), and 95.22% (6,176/6,486 functions), with 2,851 lines uncovered. Project-wide 100% remains open.

PostgreSQL trend-detail tests now drop each isolated test table after validating its successful read, then verify all three query failures retain the correct database-operation context. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,818 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). `trend_analyzer.rs` now measures 100% for lines, regions, and functions (245/245, 37/37, and 266/266); workspace coverage is 95.15% (55,839/58,686 lines), 90.86% (53,886/59,305 regions), and 95.27% (6,179/6,486 functions), with 2,847 lines uncovered. Project-wide 100% remains open.

PagerDuty channel construction now tests propagation of a `reqwest::ClientBuilder` failure using an invalid user-agent and confirms the existing `TlsError::RequestError` mapping. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,819 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). `pagerduty.rs` now covers the previously missed LLVM region and measures 100% lines, regions, and functions (81/81, 103/103, and 9/9); line coverage was already 100% before the test. Workspace coverage is 95.15% (55,846/58,694 lines), 90.86% (53,891/59,310 regions), and 95.27% (6,180/6,487 functions), with 2,848 lines uncovered. Project-wide 100% remains open.

API client-IP middleware now tests the missing-peer case and confirms it returns `None` when no `ConnectInfo` extension is present. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,820 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). `src/api/middleware/proxy.rs` now covers the previously missed LLVM region and measures 100% lines, regions, and functions (21/21 lines, 16/16 regions, and 6/6 functions); its line coverage was already 100% before the test. Workspace coverage remains 95.15% (55,846/58,694 lines), 90.86% (53,892/59,310 regions), and 95.27% (6,180/6,487 functions), with 2,848 lines uncovered. Project-wide 100% remains open.

Scan-request validation now has an explicit passing test for separate mTLS key and certificate files without a combined bundle. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,821 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). This behavioral case does not change aggregate LLVM coverage: workspace remains at 95.15% lines (55,846/58,694), 90.86% regions (53,892/59,310), and 95.27% functions (6,180/6,487), with 2,848 lines uncovered. Project-wide 100% remains open.

DROWN SSLv2 record reading now separates successful byte-count handling from shared record parsing, preserving the existing outcomes for complete records, malformed records, recoverable read errors, and timeouts. Its 15 focused tests and the full locked workspace/all-features/all-targets LLVM run pass (4,821 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace line misses decrease from 2,848 to 2,847; line coverage remains 95.15% (55,848/58,695), with 90.87% region coverage (53,894/59,311) and 95.27% function coverage (6,180/6,487). `read_io.rs` still reports one uncovered line, so project-wide 100% remains open.

Scan idempotency fingerprint serialization now uses a small generic helper so its safe internal-error mapping can be tested with a failing serializer, which the current concrete scan option types cannot produce. The focused case verifies the underlying serialization detail is not returned. The full locked workspace/all-features/all-targets LLVM run passes (4,822 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets); `scans.rs` reduces its uncovered lines from 19 to 15. Workspace coverage is 95.16% (55,854/58,697 lines), 90.87% (53,901/59,314 regions), and 95.28% (6,182/6,488 functions), with 2,843 lines uncovered. Project-wide 100% remains open.

Scan creation now has a route-level success test for a configured webhook signing secret and `Idempotency-Key`. It verifies the queued job retains the webhook URL and fingerprint, using a public IP literal so validation does not depend on external DNS. The full locked workspace/all-features/all-targets LLVM run passes (4,823 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets); `scans.rs` reduces its uncovered lines from 15 to 14. Workspace coverage is 95.16% (55,855/58,697 lines), 90.88% (53,902/59,314 regions), and 95.28% (6,182/6,488 functions), with 2,842 lines uncovered. Project-wide 100% remains open.

Scan cancellation now tests an underlying queue failure and confirms the route returns a safe internal error without exposing backend details. The focused case and full locked workspace/all-features/all-targets LLVM run pass (4,824 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets); `scans.rs` reduces its uncovered lines from 14 to 10. Workspace coverage is 95.16% (55,859/58,697 lines), 90.88% (53,907/59,314 regions), and 95.30% (6,183/6,488 functions), with 2,838 lines uncovered. Project-wide 100% remains open.

The logger's sustained concurrent-write soak now paces four producers at up to 1,000 events per second each over 30 seconds. This keeps the test's lossy non-blocking queue within a bounded drain workload while still checking that all attempted writes are either persisted or counted as dropped; the isolated soak and full workspace LLVM run pass.

Padding Oracle CBC setup now has focused coverage for protocol-bound configuration outcomes and cancelled blocking tasks, including safe error mapping. The full locked workspace/all-features/all-targets LLVM run passes (4,837 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). `src/vulnerabilities/padding_oracle_2016.rs` measures 145/146 lines; workspace coverage is 95.17% (55,872/58,707 lines), 90.89% (53,919/59,323 regions), and 95.32% (6,187/6,491 functions), with 2,835 lines uncovered. Project-wide 100% remains open.

The vulnerability TLS error classifier now directly tests that OpenSSL setup failures remain inconclusive. The full locked workspace/all-features/all-targets LLVM run passes (4,838 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). `src/utils/network.rs` reduces its missed lines from 44 to 43 (485/528 covered); workspace coverage is 95.17% (55,873/58,707 lines), 90.89% (53,920/59,323 regions), and 95.32% (6,187/6,491 functions), with 2,834 lines uncovered. Project-wide 100% remains open.

The OpenSSL transcript callback now has a test for a poisoned capture mutex and safely ignores the message without unwinding across FFI. The full locked workspace/all-features/all-targets LLVM run passes (4,839 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). `src/certificates/advanced.rs` improves from 695/741 to 696/741 covered lines; workspace coverage remains 95.17% (55,873/58,707 lines), 90.89% (53,920/59,323 regions), and 95.32% (6,187/6,491 functions), with 2,834 lines uncovered. Project-wide 100% remains open.

Winshock's TLS record reader now expresses its buffer bound directly in the loop condition, removing a redundant inner break check while preserving EOF, timeout, and fragmented-record behavior. The full locked workspace/all-features/all-targets LLVM run passes (4,839 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace coverage is 95.17% (55,872/58,705 lines), 90.89% (53,919/59,321 regions), and 95.32% (6,187/6,491 functions), with 2,833 lines uncovered; `read_io.rs` still has one missed LLVM line. Project-wide 100% remains open.

Early Data sizing now has a loopback TLS 1.3 test where the initial handshake succeeds but the subsequent session-resumption connection closes. This verifies that `get_max_early_data_size` reports TLS 1.3 support with an inconclusive early-data result instead of claiming support or propagating a transport error. The focused LLVM test and full locked workspace/all-features/all-targets run pass (4,840 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace coverage is 95.19% (55,881/58,705 lines), 90.91% (53,927/59,321 regions), and 95.33% (6,188/6,491 functions), with 2,824 lines uncovered. Project-wide 100% remains open.

Early Data probing now relies on the nonempty-address invariant from `probe_addrs()` and exhaustive per-address outcomes, removing three unreachable fallback paths. The 23 focused Early Data tests and full locked workspace/all-features/all-targets LLVM run pass (4,829 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). The module's uncovered lines decrease from 37 to 16; workspace coverage is 95.21% (55,875/58,689 lines), 90.92% (53,921/59,308 regions), and 95.33% (6,188/6,491 functions), with 2,814 lines uncovered. Project-wide 100% remains open.

API-key authentication now tests a wrong secret with the same length as a configured key, exercising the constant-time comparison's nonmatching outcome after the safe length prefilter. The focused case and full locked workspace/all-features/all-targets LLVM run pass (4,830 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace coverage is 95.21% (55,876/58,689 lines), 90.92% (53,922/59,308 regions), and 95.33% (6,188/6,491 functions), with 2,813 lines uncovered. Project-wide 100% remains open.

The API-key mismatch case exercises the previously unvisited same-length comparison result in `ApiConfig::authenticate_key`; `src/api/config.rs` improves from 4 to 3 missed LLVM lines. The repeated full locked workspace/all-features/all-targets run passes (4,830 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace totals remain 2,813 uncovered lines (95.21% line, 90.92% region, and 95.33% function coverage), so 100% remains open.

`ScanAssessment::from_scan_results` now has a test with both supported and unsupported protocol results, verifying that only supported protocols enter the assessment. Its full-run LLVM row is now 100% for lines, regions, and functions (25/25, 20/20, and 4/4). The focused test passes, and the full locked workspace/all-features/all-targets LLVM run passes (4,831 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace coverage remains 95.21% (58,689 lines, 2,813 missed), 90.92% (59,308 regions), and 95.33% (6,491 functions); project-wide 100% remains open.

`ScanRequest::has_effective_scan_workload` now tests that `show_groups` activates work only when `no_groups` is false, covering both sides of that option gate. `src/application/scan_request/phases.rs` now measures 100% for lines, regions, and functions (109/109, 123/123, and 21/21). The focused case and full locked workspace/all-features/all-targets LLVM run pass (4,832 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace line coverage remains 95.21% (58,689 lines, 2,813 missed); region coverage improves to 90.92% (5,385 missed of 59,308), and function coverage remains 95.33% (6,491 functions). Project-wide 100% remains open.

`EvaluateCompliance::execute_with_provider` now tests successful framework loading and propagation of provider failures. `src/application/use_cases/evaluate_compliance.rs` measures 100% for lines, regions, and functions (16/16, 11/11, and 2/2). Both focused tests and the full locked workspace/all-features/all-targets LLVM run pass (4,834 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace coverage is 95.21% (58,689 lines, 2,813 missed), 90.92% (59,308 regions, 5,384 missed), and 95.33% (6,491 functions); project-wide 100% remains open.

The SSH configuration scanner now has a test for rejecting invalid UTF-8 bytes through the existing file-read error path. `src/pqc/scanners/ssh_scanner.rs` now measures 100% for lines, regions, and functions (96/96, 97/97, and 10/10). The focused case and full locked workspace/all-features/all-targets LLVM run pass (4,835 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace line coverage remains 95.21% (58,689 lines, 2,813 missed), region coverage is 90.92% (59,308 regions, 5,383 missed), and function coverage is 95.33% (6,491 functions). Project-wide 100% remains open.

CLI compliance validation now tests omitted severity as a valid unfiltered setting and ensures invalid severity is checked after valid output formats. All nine `cli::compliance_args` tests pass, and the module now measures 100% for lines, regions, and functions (46/46, 33/33, and 4/4). The full locked workspace/all-features/all-targets LLVM run passes (4,836 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace coverage is 95.21% (58,689 lines, 2,813 missed), 90.93% (59,308 regions, 5,382 missed), and 95.33% (6,491 functions); project-wide 100% remains open.

Rating trend analysis now tests propagation of a SQL query failure after the SQLite pool has been closed. The focused case and full locked workspace/all-features/all-targets LLVM run pass (4,837 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). `src/db/analytics/rating_trend.rs` is now 100% for lines, regions, and functions (46/46, 38/38, and 2/2); global missed regions decrease to 5,381 of 59,308. Workspace line coverage remains 95.21% (58,689 lines, 2,813 missed) and function coverage 95.33% (6,491 functions), so project-wide 100% remains open.

Banner detection now tests FileZilla and ProFTPD FTP banners, Dovecot and Cyrus POP3 banners without generic protocol keywords, plus an unknown `220` banner. The redundant `proftpd` substring check was removed because it is already matched by `ftp`. `src/protocols/auto_detection/heuristics.rs` now measures 100% for lines, regions, and functions (90/90, 109/109, and 7/7). The focused heuristic tests and full locked workspace/all-features/all-targets LLVM run pass (4,837 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace coverage is 95.21% (58,689 lines, 2,813 missed), 90.93% (59,307 regions, 5,379 missed), and 95.33% (6,491 functions); project-wide 100% remains open.

Network runtime tests now cover rejection of unsupported proxy schemes and a request with no configured proxy. The focused runtime tests and full locked workspace/all-features/all-targets LLVM run pass (4,839 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). The module has 100% line and function coverage (11/11 and 4/4) but one LLVM region remains uncovered (11/12); workspace coverage remains 95.21% (58,688 lines, 2,813 missed), 90.93% (59,307 regions, 5,379 missed), and 95.33% (6,491 functions). Project-wide 100% remains open.

TLS renegotiation record sizing now returns `Option<usize>` directly because its calculation cannot fail; both callers and boundary tests use that infallible contract. `src/protocols/renegotiation/record.rs` now measures 100% for lines, regions, and functions (27/27, 30/30, and 3/3). The four focused record tests and full locked workspace/all-features/all-targets LLVM run pass (4,839 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace coverage is 95.21% (58,688 lines, 2,813 missed), 90.93% (59,306 regions, 5,378 missed), and 95.33% (6,491 functions); project-wide 100% remains open.

STARTTLS response reading now tests propagation of an underlying asynchronous reader error from `fill_buf()`. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,840 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). `src/starttls/response.rs` measures 100% of lines and functions (106/106 and 12/12); workspace totals remain 95.21% (58,688 lines, 2,813 missed), 90.93% (59,306 regions, 5,378 missed), and 95.33% (6,491 functions). Project-wide 100% remains open.

The OpenSSL CBC probe now routes unsupported TLS protocol bounds through a small, directly tested fallback that returns `Inconclusive` without starting a handshake. The focused fallback test and full locked workspace/all-features/all-targets LLVM run pass (4,840 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). The fallback branch is now exercised on this platform; workspace totals remain 95.21% (58,688 lines, 2,813 missed), 90.93% (59,306 regions, 5,378 missed), and 95.33% (6,491 functions). Project-wide 100% remains open.

A valid security-header test now covers the accepted HSTS preload, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, and Permissions-Policy paths. `src/http/headers.rs` now has 100% line, region, and function coverage (440/440, 395/395, and 22/22). The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,841 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace coverage is 95.21% (58,688 lines, 2,809 missed), 90.94% (59,306 regions, 5,373 missed), and 95.33% (6,491 functions); project-wide 100% remains open.

CT log URL validation now has a focused case for malformed input without a raw authority, exercising the parse rejection before DNS resolution. The focused test and full locked workspace/all-features/all-targets LLVM run pass; workspace coverage is 95.22% (58,688 lines, 2,807 missed), 90.95% (59,306 regions, 5,369 missed), and 95.35% (6,491 functions). The unreachable HTTP-client builder fallback remains unforced; project-wide 100% remains open.

OCSP stapling ServerHello parsing now returns `bool` because every parser outcome is already a definite present/absent result; its caller and tests no longer carry an unreachable `None` branch. A full locked workspace/all-features/all-targets LLVM run passes (4,843 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). `src/certificates/revocation/stapling.rs` has 96.63% line coverage (258/267); remaining misses include the statically valid TLS Feature OID conversion and ASN.1 sequence conversion errors. Workspace coverage is 95.22% (58,684 lines, 2,806 missed), 90.95% (59,305 regions, 5,368 missed), and 95.35% (6,491 functions). The BEAST local TLS 1.0 fixture failed once during a full run, passed 10 consecutive focused reruns, and passed in the successful full rerun; its assertion now reports server handshake errors to aid future diagnosis. Project-wide 100% remains open.

CT log leaf parsing now relies on proven wire-format bounds instead of redundant millisecond conversion checks, duplicate X.509 minimum-length validation, and an optional slice lookup after explicit range validation. All 17 focused parser tests and the full locked workspace/all-features/all-targets LLVM run pass (4,843 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). `src/ct_logs/parser.rs` now has 100% line and function coverage (156/156 and 16/16) and 94.04% region coverage (151/160). Workspace coverage is 95.25% (58,661 lines, 2,787 missed), 90.98% (59,280 regions, 5,348 missed), and 95.41% (6,487 functions); project-wide 100% remains open.

Winshock now tests the malformed ClientKeyExchange path where a peer responds with a TLS record length larger than the response buffer; the expected outcome remains inconclusive. The focused case and full locked workspace/all-features/all-targets LLVM run pass (4,844 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). `src/vulnerabilities/winshock.rs` now has 96.88% line coverage (124/128), with three remaining lines for a blocking-task join failure, an empty generated ClientHello, and the platform-dependent TCP reset outcome. Workspace coverage is 95.25% (58,661 lines, 2,784 missed), 90.98% (59,280 regions, 5,345 missed), and 95.41% (6,487 functions); project-wide 100% remains open.

`ScanWorkflow` now lazily builds one assessment and shares it when compliance and policy evaluation are both requested; a combined success-path test verifies both result types are returned. The focused case and full locked workspace/all-features/all-targets LLVM run pass (4,856 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace coverage is 95.27% for lines (56,504/59,277), 91.00% for regions (53,942/59,277), and 95.44% for functions (6,191/6,487), with 2,773 lines uncovered. Project-wide 100% remains open.

`ScanWorkflow` now also has a regression test for compliance and policy evaluator failures, confirming both errors propagate through the workflow boundary. The focused case and full locked workspace/all-features/all-targets LLVM run pass (4,857 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace coverage is 95.28% for lines (55,885/58,656), 91.00% for regions (53,944/59,277), and 95.44% for functions (6,191/6,487), with 2,771 lines uncovered. Project-wide 100% remains open.

Winshock no longer checks whether the generated TLS 1.2 ClientHello is empty: `ClientHelloBuilder::build_minimal` produces an encoded message or returns an error, and the loopback integration test confirms the message reaches the peer. The focused Winshock integration test and full locked workspace/all-features/all-targets LLVM run pass (4,857 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace coverage is 95.28% for lines (55,883/58,653), 91.00% for regions (53,942/59,274), and 95.44% for functions (6,191/6,487), with 2,770 lines uncovered. Project-wide 100% remains open.

Winshock now has a loopback test that sends the malformed ClientKeyExchange and closes the peer with unread payload, producing a TCP reset; it verifies the probe reports `Inconclusive` instead of a vulnerability. The focused case and full locked workspace/all-features/all-targets LLVM run pass (4,858 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). The report confirms the reset classification branch ran. Workspace coverage is 95.28% for lines (55,884/58,653), 91.01% for regions (53,943/59,274), and 95.44% for functions (6,191/6,487), with 2,769 lines uncovered. Project-wide 100% remains open.

The API rate-limit middleware now creates its 429 response directly and treats its JSON body and decimal header values according to their concrete infallible inputs, removing unreachable serialization/header/response-builder fallbacks. The focused allow/429/bypass test and full locked workspace/all-features/all-targets LLVM run pass (4,858 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace coverage is 95.30% for lines (55,906/58,666), 91.02% for regions (53,955/59,276), and 95.47% for functions (6,191/6,485), with 2,760 lines uncovered. Project-wide 100% remains open.

Rate-limit LRU indexing now has deterministic coverage for repeated access within the same timestamp, confirming an existing key is not duplicated in its timestamp bucket. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,859 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace coverage is 95.30% for lines (55,911/58,669), 91.03% for regions (53,963/59,281), and 95.48% for functions (6,193/6,486), with 2,758 lines uncovered. Project-wide 100% remains open.

Winshock Schannel detection now maps blocking-task cancellation through a small tested result adapter, preserving its domain error. The focused cancellation test and full locked workspace/all-features/all-targets LLVM run pass (4,860 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). LLVM confirms `src/vulnerabilities/winshock.rs` has no uncovered executable lines. Workspace coverage is 95.30% for lines (55,922/58,677), 91.04% for regions (53,972/59,286), and 95.50% for functions (6,195/6,487), with 2,755 lines uncovered. Project-wide 100% remains open.

TLS group probing now has a loopback test for a refused TCP connection, verifying that an unreachable address yields an inconclusive result. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,861 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace line coverage is 95.31% (55,924/58,677), region coverage is 91.04% (53,972/59,286), and function coverage is 95.50% (6,195/6,487), with 2,753 lines uncovered. Project-wide 100% remains open.

Scan persistence now routes revocation serialization through a tested adapter, confirming serializer failures retain the persistence-specific `ParseError` context. The focused case and full locked workspace/all-features/all-targets LLVM run pass (4,862 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). LLVM confirms `src/db/mod.rs` has no uncovered executable lines. Workspace coverage is 95.31% for lines (55,927/58,677), 91.04% for regions (53,978/59,289), and 95.51% for functions (6,197/6,488), with 2,750 lines uncovered. Project-wide 100% remains open.

CT log source client construction now exercises the failed-builder fallback, checks the default client remains usable, and verifies the structured degraded-fallback event. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,863 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace coverage is 95.32% for lines (55,934/58,680), 91.05% for regions (53,986/59,293), and 95.53% for functions (6,199/6,489), with 2,746 lines uncovered. LLVM still lists the tracing macro's three source lines in `ct_logs/sources.rs` as uncovered despite the captured event; project-wide 100% remains open.

Must-Staple validation now relies on the parser's guaranteed sequence type and the standard TLS Feature OID instead of carrying unreachable conversion-error fallbacks. Coverage-only `inline(never)` keeps the malformed duplicate-extension path visible to LLVM without changing release builds. The focused Must-Staple tests and full locked workspace/all-features/all-targets LLVM run pass (4,863 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). LLVM confirms `src/certificates/revocation/stapling.rs` has no uncovered executable lines. Workspace coverage is 95.34% for lines (55,935/58,672), 91.06% for regions (53,986/59,285), and 95.56% for functions (6,199/6,487), with 2,737 lines uncovered. Project-wide 100% remains open.

Scan result retrieval now matches every `ScanStatus` directly, including explicit running-state behavior; target-validation and fingerprint handling also use their proven invariants explicitly. Result serialization failures are tested with a failing serializer and remain safely mapped without exposing private details. Focused API tests and the full locked workspace/all-features/all-targets LLVM run pass (4,864 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). LLVM confirms `src/api/routes/scans.rs` has no uncovered executable lines. Workspace coverage is 95.35% for lines (55,944/58,671), 91.08% for regions (53,987/59,275), and 95.59% for functions (6,200/6,486), with 2,727 lines uncovered. Project-wide 100% remains open.

TLS key-exchange group probes now report cancelled or panicked blocking tasks as structured `tls.group.probe_task.failed` warnings while preserving an inconclusive outcome; a test captures both events and also covers successful task results. The focused case and full locked workspace/all-features/all-targets LLVM run pass (4,854 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace coverage is 95.35% for lines (55,957/58,683), 91.08% for regions (53,998/59,289), and 95.59% for functions (6,201/6,487), with 2,726 lines uncovered. The emitted tracing event is asserted by the test; LLVM does not attribute the tracing macro's structured field expressions to executable source regions. Project-wide 100% remains open.

Revocation URL validation now tests a scheme-less malformed value, exercising the raw-host parser's early return before URL parsing. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,854 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace coverage improves to 95.36% for lines (55,960/58,683), 91.08% for regions (53,999/59,289), and 95.59% for functions (6,201/6,487), with 2,723 lines uncovered. `src/certificates/revocation/http.rs` still has one missed line in its resolver error path; project-wide 100% remains open.

Padding-oracle testing now checks the public test path when its target has no socket addresses and verifies the `NoSocketAddresses` error is preserved. The focused LLVM case and full locked workspace/all-features/all-targets run pass (4,855 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). `src/vulnerabilities/padding_oracle_2016.rs` improves from 10 to 8 missed LLVM regions; workspace coverage measures 95.35% for lines (55,957/58,683), 91.08% for regions (54,000/59,289), and 95.59% for functions (6,201/6,487), with 2,726 lines uncovered. Project-wide 100% remains open.

Global WebSocket send-task completion now passes through a tested result boundary: clean completion emits no failure event, while existing integration tests verify panic failures retain the structured event. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,856 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). `src/api/ws/progress.rs` reduces missed lines from 48 to 47; workspace coverage is 95.36% for lines (55,961/58,686), 91.08% for regions (54,004/59,292), and 95.59% for functions (6,202/6,488), with 2,725 lines uncovered. Project-wide 100% remains open.

The WebSocket send-task boundary now also tests a cancelled Tokio task and confirms that it emits the structured failure event with `error_code=other`; the focused test and full locked workspace/all-features/all-targets LLVM run pass (4,857 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). The new case covers one additional region in `src/api/ws/progress.rs` (140 missed regions, 47 missed lines); total workspace coverage remains 95.36% for lines (55,961/58,686), 91.08% for regions (54,005/59,292), and 95.59% for functions (6,202/6,488), with 2,725 lines uncovered. Project-wide 100% remains open.

The CT source-list client's degraded-fallback event is now formatted as one structured logging invocation, allowing LLVM to count the exercised event line while the existing test verifies its event name and error type. The local BEAST TLS 1.0 fixture now allows 10 seconds for a handshake under instrumentation; the previous 2-second timeout failed during the full coverage run with a read-would-block error. The focused BEAST test and full locked workspace/all-features/all-targets LLVM run pass (4,857 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace coverage is 95.36% for lines (55,960/58,683), 91.08% for regions (54,004/59,292), and 95.59% for functions (6,202/6,488), with 2,723 lines uncovered. Project-wide 100% remains open.

CAA success now has a structured-event test that enables DEBUG and checks the completion event name, record count, outcome, and duration. Its event invocation is kept on one source line so LLVM attributes the executed structured log to coverage. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,858 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace coverage is 95.37% for lines (55,961/58,679), 91.08% for regions (54,005/59,292), and 95.59% for functions (6,202/6,488), with 2,718 lines uncovered. Project-wide 100% remains open.

JSON certificate-inventory domain-count validation now has a directly tested boundary: the configured maximum of 100,000 is accepted and 100,001 is rejected with the existing diagnostic. This isolates the guard because the earlier 10 MiB file-size limit can reject large serialized inventories before they reach the count check. The focused case and full locked workspace/all-features/all-targets LLVM run pass (4,859 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace coverage measures 95.38% for lines (55,971/58,682), 91.09% for regions (54,011/59,297), and 95.59% for functions (6,203/6,489), with 2,711 lines uncovered. Project-wide 100% remains open.

Raw cipher probing now has local-server coverage for an oversized SNI override, an over-limit TLS record, a truncated record body, and a read timeout; each remains inconclusive rather than being reported as supported or rejected. The classifier also tests a declared length larger than its response buffer. The focused cases and full locked workspace/all-features/all-targets LLVM run pass (4,862 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace coverage is 95.39% for lines (55,975/58,682), 91.10% for regions (54,017/59,297), and 95.59% for functions (6,203/6,489), with 2,707 lines uncovered. Project-wide 100% remains open.

SQLite certificate comparison now verifies its query-error mapping and rejects an invalid integer value in the optional DER byte field with the field-specific database diagnostic. The focused tests and full locked workspace/all-features/all-targets LLVM run pass (4,863 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace coverage is 95.40% for lines (55,984/58,682), 91.11% for regions (54,024/59,297), and 95.62% for functions (6,205/6,489), with 2,698 lines uncovered. Project-wide 100% remains open.

SQLite certificate comparison now also verifies the `cert_id` decoding diagnostic against a deliberately malformed local schema. `src/db/analytics/scan_comparator/certificates.rs` reaches 100% line and function coverage in the full locked workspace/all-features/all-targets LLVM run, which passes 4,864 main-crate tests with 11 ignored plus enabled integration, workspace, and benchmark targets. Overall workspace coverage is 95.41% for lines (55,991/58,682), 91.11% for regions (54,028/59,297), and 95.64% for functions (6,206/6,489), with 2,691 lines uncovered. Project-wide 100% remains open.

Heartbleed tests now cover the no-address error, initial ServerHello timeout, missing and malformed heartbeat extensions, and a timed-out malicious-heartbeat response using local TCP fixtures. The focused Heartbleed tests and full locked workspace/all-features/all-targets LLVM run pass (4,868 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). `src/vulnerabilities/heartbleed.rs` measures 97.86% line coverage (137/140); its non-timeout heartbeat read-error branch remains unexercised. Overall workspace coverage is 95.43% for lines (55,999/58,682), 91.12% for regions (54,034/59,297), and 95.64% for functions (6,206/6,489), with 2,683 lines uncovered. Project-wide 100% remains open.

Certificate pinning now exercises OpenSSL's public-key extraction error using a DER fixture with an unsupported public-key algorithm identifier. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,880 main-crate tests started, plus enabled integration, workspace, and benchmark targets). The test covers the extraction error path in `src/certificates/parser/fingerprints.rs`; workspace coverage is 95.43% for lines (56,003/58,682), 91.13% for regions (54,038/59,297), and 95.65% for functions (6,207/6,489), with 2,679 lines uncovered. Project-wide 100% remains open.

The raw cipher-probe parser now uses its minimum-length guards directly when reading TLS record and handshake fields, and computes the record size from a bounded 16-bit length. This removes unreachable short-slice and integer-overflow fallbacks while preserving inconclusive handling for malformed records. All 13 focused cipher-probe tests and the full locked workspace/all-features/all-targets LLVM run pass (4,880 main-crate tests started, plus enabled integration, workspace, and benchmark targets). `src/vulnerabilities/cipher_probe.rs` now has 100% executable line coverage. Overall workspace coverage is 95.44% for lines (55,988/58,661), 91.14% for regions (54,029/59,282), and 95.67% for functions (6,203/6,484), with 2,673 lines uncovered. Project-wide 100% remains open.

Heartbleed now has a local TCP reset test that verifies a non-timeout heartbeat read failure is reported as an inconclusive connection error. The focused case and full locked workspace/all-features/all-targets LLVM run pass (4,881 main-crate tests started, plus enabled integration, workspace, and benchmark targets). `src/vulnerabilities/heartbleed.rs` has 100% executable line coverage. Workspace coverage is 95.45% for lines (55,991/58,661), 91.14% for regions (54,031/59,282), and 95.67% for functions (6,203/6,484), with 2,670 lines uncovered. Project-wide 100% remains open.

Certificate-inventory file loading now has a Unix test for the permission-denied open path after metadata validation. The parser also routes the validated non-empty line into target parsing rather than silently continuing on an impossible empty-field state. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,882 main-crate tests started, plus enabled integration, workspace, and benchmark targets). LLVM reports no uncovered executable lines in `src/monitor/inventory.rs`. Workspace coverage is 95.46% for lines (55,995/58,660), 91.15% for regions (54,035/59,281), and 95.68% for functions (6,204/6,484), with 2,665 lines uncovered. Project-wide 100% remains open.

CAA command execution now has a subprocess test with a temporary `dig` executable, covering successful output parsing and command-not-found propagation without changing the concurrent test process's `PATH`. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,884 main-crate tests started, plus enabled integration, workspace, and benchmark targets). LLVM reports no uncovered executable lines in `src/certificates/caa.rs`. Workspace coverage is 95.47% for lines (56,002/58,660), 91.16% for regions (54,043/59,281), and 95.71% for functions (6,206/6,484), with 2,658 lines uncovered. Project-wide 100% remains open.

Policy creation no longer translates `sanitize_path` errors a second time after request names have already been reduced to safe filename characters. The full path containment and traversal validation remain in `sanitized_policy_path`; focused create/get coverage and the full locked workspace/all-features/all-targets LLVM run pass (4,884 main-crate tests started, plus enabled integration, workspace, and benchmark targets). Overall workspace coverage is 95.48% for lines (56,003/58,655), 91.17% for regions (54,044/59,277), and 95.73% for functions (6,206/6,483), with 2,652 lines uncovered. Project-wide 100% remains open.

TLS intolerance ClientHello tests now cover SNI omission for IP targets, the 100-byte padding fallback for large SNI values, and rejection of nested SNI lengths that exceed 16 bits. Fixed-size extension lengths no longer carry impossible overflow branches, and finalization writes into the fixed offsets guaranteed by the builder prefix. The focused tests and full locked workspace/all-features/all-targets LLVM run pass (4,886 main-crate tests started; 4,875 passed and 11 ignored, plus enabled integration, workspace, and benchmark targets). LLVM reports one unexercised clock-before-epoch fallback line in `src/protocols/intolerance/client_hello.rs`; workspace coverage is 95.51% for lines (56,006/58,641), 91.20% for regions (54,049/59,265), and 95.79% for functions (6,208/6,481), with 2,635 lines uncovered. Project-wide 100% remains open.

Anycast detection now has a regression test for successful scans whose certificate chains are empty or lack a SHA-256 fingerprint. It verifies those incomplete observations do not produce a false anycast result and remain classified as uncertain. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,887 main-crate tests started; 4,876 passed and 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace coverage remains 95.51% for lines (56,006/58,641), with 2,635 lines uncovered; the new inputs exercise branches already represented by LLVM's line map. Project-wide 100% remains open.

API credential-store tests now cover rotation and revocation requests for an unknown key ID and verify both errors leave the stored credential snapshot unchanged. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,888 main-crate tests started; 4,877 passed and 11 ignored, plus enabled integration, workspace, and benchmark targets). The workspace remains at 95.51% line coverage (56,006/58,641), with 2,635 lines uncovered. Project-wide 100% remains open.

The TLS intolerance ClientHello timestamp conversion now has deterministic coverage for pre-Unix-epoch clocks and values beyond the 32-bit wire field. The full locked workspace/all-features/all-targets LLVM run passes (4,878 main-crate tests passed and 11 ignored, plus enabled integration, workspace, and benchmark targets). LLVM reports 100% executable line coverage in `src/protocols/intolerance/client_hello.rs` (162/162); workspace line coverage increased to 56,008/58,643 (95.51%), with 2,635 lines uncovered. Project-wide 100% remains open.

Policy evaluation now accepts the project's scanner and evaluator ports internally, while the HTTP route continues to use the default implementations. A local stub-scanner test covers the successful route flow from policy loading through the presented response without network access. The full locked workspace/all-features/all-targets LLVM run passes (4,879 main-crate tests passed and 11 ignored, plus enabled integration, workspace, and benchmark targets). LLVM reports 100% executable line coverage in `src/api/routes/policies.rs` (175/175); workspace line coverage is 56,036/58,664 (95.52%), with 2,628 lines uncovered. Project-wide 100% remains open.

CLI router tests now exercise the `diff` and `remediate` subcommands plus worker-mode validation for conflicting modes and missing API/database configuration. The full locked workspace/all-features/all-targets LLVM run passes (4,881 main-crate tests passed, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace coverage is 95.54% for lines (56,046/58,664; 2,618 missed), 91.24% for regions (54,087/59,282), and 95.81% for functions (6,212/6,484). `src/commands/router.rs` has 94.58% executable line coverage. Project-wide 100% remains open.

HTTP proxy parsing now has a regression test for invalid UTF-8 in percent-encoded credentials, verifying rejection without echoing the credential text. The focused case and full locked workspace/all-features/all-targets LLVM run pass (4,882 main-crate tests passed, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace line coverage remains 95.54% (56,048/58,664; 2,616 missed), regions 91.24% (54,091/59,282), and functions 95.82% (6,213/6,484). The parser's malformed credential decode path is now covered; project-wide 100% remains open.

HTTP proxy tests now cover invalid and incomplete response lines, malformed/non-success CONNECT status lines, empty/refused address lists, unauthenticated and username-only URLs, and bracketed IPv6 normalization. All 40 proxy unit tests pass; the full locked workspace/all-features/all-targets LLVM run passes (4,888 main-crate tests passed, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace coverage is 95.57% for lines (56,066/58,664; 2,598 missed), 91.27% for regions (54,108/59,282), and 95.88% for functions (6,217/6,484). Project-wide 100% remains open.

HTTP CONNECT now has a loopback test that verifies responses with more than 100 headers are rejected. The proxy module's executable line coverage is 95.13% (215/226; 11 missed), and region coverage is 92.09%. The full locked workspace/all-features/all-targets LLVM run passes (4,889 main-crate tests passed, 11 ignored, plus enabled integration, workspace, and benchmark targets); workspace coverage remains 95.57% for lines (56,066/58,664; 2,598 missed), 91.27% for regions, and 95.88% for functions. Project-wide 100% remains open.

The API router's slow test endpoint now has a successful-path test using Tokio's paused clock, complementing the existing request-timeout case without adding wall-clock delay. The full locked workspace/all-features/all-targets LLVM run passes (4,890 main-crate tests passed, 11 ignored, plus enabled integration, workspace, and benchmark targets). `src/api/server.rs` has 88.63% executable line coverage (304/343; 39 missed). Workspace coverage improves to 95.57% for lines (56,068/58,664; 2,596 missed), 91.28% for regions (54,111/59,282), and 95.88% for functions (6,217/6,484). Project-wide 100% remains open.

Scan export tests now cover successful multi-IP JSON artifact creation and the non-quiet Hello export path. The full locked workspace/all-features/all-targets LLVM run passes (4,891 main-crate tests passed, 11 ignored, plus enabled integration, workspace, and benchmark targets). `src/commands/scan_exporter.rs` has 93.14% executable line coverage (326/350; 24 missed). Workspace coverage is 95.60% for lines (56,082/58,664; 2,582 missed), 91.31% for regions (54,130/59,282), and 95.90% for functions (6,218/6,484). Project-wide 100% remains open.

Logging tests now call the production `LogWriter` directly and verify that writes and flushes reach its rolling file destination. The full locked workspace/all-features/all-targets LLVM run passes (4,892 main-crate tests passed, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace coverage remains 95.60% for lines (56,081/58,664; 2,583 missed), 91.31% for regions (54,129/59,282), and 95.90% for functions (6,218/6,484). Project-wide 100% remains open.

Monitor command tests now exercise formatted alert outcomes, safe error messages, and startup propagation when the configured domain inventory cannot be loaded. The full locked workspace/all-features/all-targets LLVM run passes (4,894 main-crate tests passed, 11 ignored, plus enabled integration, workspace, and benchmark targets). `src/commands/monitor.rs` has 94.12% executable line coverage (80/85; 5 missed). Workspace coverage is 95.62% for lines (56,094/58,664; 2,570 missed), 91.34% for regions (54,146/59,282), and 95.93% for functions (6,220/6,484). Project-wide 100% remains open.

Logging fallback tests now execute the production reporters for dropped events and failed file writes, in addition to validating their structured event formats. The full locked workspace/all-features/all-targets LLVM run passes (4,895 main-crate tests passed, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace coverage is 95.63% for lines (56,102/58,664; 2,562 missed), 91.36% for regions (54,162/59,282), and 95.94% for functions (6,221/6,484). Project-wide 100% remains open.

Webhook retries now use a non-fallthrough loop after clamping the configured attempt count to at least one, removing an unreachable panic path. The local HTTP test verifies a zero attempt setting still makes one request and does not retry a permanent failure. The full locked workspace/all-features/all-targets LLVM run passes (4,895 main-crate tests passed, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace coverage is 95.63% for lines (56,103/58,664; 2,561 missed), 91.37% for regions (54,163/59,282), and 95.94% for functions (6,221/6,484). Project-wide 100% remains open.

WebSocket progress tests now serialize access to their shared global log collector, fixing parallel-run flakiness. Scan progress messages also use `Value::to_string()` directly, removing impossible JSON serialization failure branches. The focused WebSocket suite (15 tests) and full locked workspace/all-features/all-targets LLVM run pass (4,895 main-crate tests passed, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace coverage remains 95.63% for lines (56,102/58,664; 2,562 missed), 91.36% for regions (54,162/59,282), and 95.94% for functions (6,221/6,484). Project-wide 100% remains open.

Monitor setup now has a regression test confirming an empty domain inventory is accepted when neither a domains file nor a CLI domain is configured. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,896 main-crate tests passed, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace line coverage is 95.63% (56,103/58,664; 2,561 missed), region coverage is 91.37% (54,163/59,282), and function coverage is 95.94% (6,221/6,484). Project-wide 100% remains open.

Cipher comparison now exercises its SQLite row-loading path and preserves the contextual database error when the cipher table is unavailable. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,897 main-crate tests passed, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace coverage is 95.64% for lines (56,106/58,664; 2,558 missed), 91.37% for regions (54,168/59,282), and 95.96% for functions (6,222/6,484). Project-wide 100% remains open.

Cipher comparison now also exercises PostgreSQL success and query-failure paths in an isolated temporary schema. The PostgreSQL-focused test and full locked workspace/all-features/all-targets LLVM run pass (4,898 main-crate tests passed, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace coverage is 95.65% for lines (56,115/58,664; 2,549 missed), 91.38% for regions (54,174/59,282), and 95.97% for functions (6,223/6,484). Project-wide 100% remains open.

Cipher diff ordering now tests each stable tie-breaker for regular cipher results and changed-cipher details. The focused case and full locked workspace/all-features/all-targets LLVM run pass (4,899 main-crate tests passed, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace coverage is 95.68% for lines (56,127/58,664; 2,537 missed), 91.41% for regions (54,191/59,282), and 96.10% for functions (6,231/6,484). Project-wide 100% remains open.

DROWN SSLv2 record reads now have an explicit regression test proving non-recoverable `InvalidData` errors propagate instead of being treated as an empty or partial read. The focused case and full locked workspace/all-features/all-targets LLVM run pass (4,900 main-crate tests passed, 11 ignored, plus enabled integration, workspace, and benchmark targets). LLVM coverage remains 95.68% for lines (56,127/58,664; 2,537 missed), 91.41% for regions (54,191/59,282), and 96.10% for functions (6,231/6,484); this path was already included in the line map. Project-wide 100% remains open.

Retryable scan failures now assert the structured `scan_job.retry.scheduled` event and `requeued` outcome, alongside the existing progress assertion. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,900 main-crate tests passed, 11 ignored, plus enabled integration, workspace, and benchmark targets). Coverage remains 95.68% for lines (56,127/58,664; 2,537 missed), 91.41% for regions (54,191/59,282), and 96.10% for functions (6,231/6,484); LLVM does not count the tracing macro expansion as covered lines. Project-wide 100% remains open.

An API job queue integration test now forces an active scan task to panic while the executor is waiting for more queued work. It verifies the panic event is emitted before shutdown, exercising the executor's active-task join path. The focused integration test and full locked workspace/all-features/all-targets LLVM run pass; workspace line coverage remains 95.68% (56,127/58,664), with 2,537 lines still missed. Project-wide 100% remains open.

An OpenTelemetry-enabled API route test now verifies that `create_scan` persists the active W3C `traceparent` into the queued background job. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,901 main-crate tests passed, 11 ignored); aggregate line coverage remains 95.68% (56,127/58,664; 2,537 missed). Project-wide 100% remains open.

Mass scan summary logging now has a structured success-event test in addition to the partial-failure case. The full locked workspace/all-features/all-targets LLVM run passes (4,902 main-crate tests passed, 11 ignored); line coverage rises to 56,128/58,664 (95.68%), with 2,536 lines missed. Project-wide 100% remains open.

HTTP proxy connection timeout handling now has an offline deterministic test using a pending connector shared with the production path. The full locked workspace/all-features/all-targets LLVM run passes (4,903 main-crate tests passed, 11 ignored); coverage is 56,139/58,675 lines (95.68%), with 2,536 missed. Project-wide 100% remains open.

A Unix CLI integration test now starts the monitor with an empty inventory, waits for `monitor.started`, sends SIGTERM, and verifies a successful graceful exit. The full locked workspace/all-features/all-targets LLVM run passes (4,903 main-crate tests passed, 11 ignored); coverage rises to 56,148/58,675 lines (95.69%), with 2,527 missed. Project-wide 100% remains open.

Proxy response-header parsing now tests its timeout with an in-memory pending stream, avoiding loopback scheduling races while exercising the same helper used by production. The full locked workspace/all-features/all-targets LLVM run passes (4,904 main-crate tests passed, 11 ignored); coverage is 56,154/58,680 lines (95.70%), with 2,526 missed. Project-wide 100% remains open.

Proxy host parsing now relies on the shared target parser's existing empty-host validation instead of repeating an unreachable check. All 43 proxy module tests and the full locked workspace/all-features/all-targets LLVM run pass (4,904 main-crate tests passed, 11 ignored); coverage is 56,151/58,677 lines (95.70%), with 2,526 missed. Proxy's remaining uncovered executable path is the empty DNS-address result. Project-wide 100% remains open.

Proxy address selection now has a regression test for an empty DNS result, covering the explicit error path without depending on external DNS. The focused proxy suite (44 tests) and full locked workspace/all-features/all-targets LLVM run pass (4,905 main-crate tests passed, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace line coverage is 56,156/58,680 (95.70%), with 2,524 executable lines missed; project-wide 100% remains open.

Mass-scan `--fail-on` handling now has a focused regression test proving that a successful scan with a matching severity returns the findings exit code, while a pre-existing scan failure keeps its original exit code. The full locked workspace/all-features/all-targets LLVM run passes (4,906 main-crate tests passed, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace line coverage is 56,172/58,690 (95.71%), with 2,518 executable lines missed; project-wide 100% remains open.

Multi-IP scan coverage now exercises scanner-construction failures and duplicate resolved addresses. The duplicate-address case verifies the report retains one result per IP after the later result overwrites the earlier entry. The full locked workspace/all-features/all-targets LLVM run passes (4,908 main-crate tests passed, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace line coverage is 56,173/58,690 (95.71%), with 2,517 executable lines missed; project-wide 100% remains open.

Scanner phase coverage now includes the default concurrency fallback, default progress reporters, and the orchestrator's default constructor. The full locked workspace/all-features/all-targets LLVM run passes (4,909 main-crate tests passed, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace line coverage is 56,183/58,690 (95.73%), with 2,507 executable lines missed; project-wide 100% remains open.

CLI validation integration coverage now exercises incompatible `--scan-all-ips`/`--first-ip-only`, history limits, cleanup days, XMPP host mode, append/overwrite, and mass-scan export options. The full locked workspace/all-features/all-targets LLVM run passes (4,909 main-crate tests passed, 11 ignored, plus enabled integration, workspace, and benchmark targets). Aggregate line coverage remains 56,183/58,690 (95.73%; 2,507 missed); project-wide 100% remains open.

Email alert coverage now exercises failed SMTP sends and connection checks against an unused loopback port, verifying both operations return contextual errors without requiring an external mail service. The full locked workspace/all-features/all-targets LLVM run passes (4,910 main-crate tests passed, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace line coverage is 56,197/58,690 (95.75%), with 2,493 executable lines missed; project-wide 100% remains open.

CLI validation tests now cover malformed MX and XMPP hostnames, XMPP trailing-dot rejection, and rejection of HTML/XML/SARIF/JUnit exports for mass scans. The full locked workspace/all-features/all-targets LLVM run passes (4,910 main-crate tests passed, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace line coverage is 56,199/58,690 (95.76%), with 2,491 executable lines missed; project-wide 100% remains open.

The mass-scan ASN source path now has an offline RIPEstat integration test that checks a local `/30` announcement expands to the expected four targets. The full locked workspace/all-features/all-targets LLVM run passes (4,911 main-crate tests passed, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace line coverage is 56,214/58,703 (95.76%), with 2,489 executable lines missed; project-wide 100% remains open.

Slack alert coverage now exercises malformed webhook URLs, expiry and validation message formatting, successful webhook delivery and connection checks, and HTTP failure responses through a local Axum server. The full locked workspace/all-features/all-targets LLVM run passes (4,914 main-crate tests passed, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace line coverage is 56,237/58,703 (95.80%), with 2,466 executable lines missed; project-wide 100% remains open.

OCSP DER coverage now includes a syntactically valid ASN.1 sequence that is not an X.509 certificate, confirming the strict parser returns a parse error. All 4,915 main-crate tests pass (11 ignored), along with enabled integration, workspace, and benchmark targets. Aggregate workspace coverage remains 56,237/58,703 lines (95.80%, 2,466 missed); this case covers an additional parser branch but does not reduce the line-level gap. Project-wide 100% remains open.

Alert-manager coverage now exercises a deduplication window that fits in `i64` but overflows `Duration::try_hours`. The full locked workspace/all-features/all-targets LLVM run passes (4,915 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace line coverage is 56,240/58,703 (95.80%), with 2,463 executable lines missed; project-wide 100% remains open.

Cipher preference coverage now exercises the RDP X.224 preamble and verifies that the TLS ClientHello follows a valid connection-confirm response using a local TCP fixture. The full locked workspace/all-features/all-targets LLVM run passes (4,916 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace line coverage remains 56,240/58,703 (95.80%, 2,463 lines missed); the cipher preference module itself now has 42 missed lines, down from 43. Project-wide 100% remains open.

The existing unreachable-target test now contributes coverage for `FallbackScsvTester::test()` under LLVM instrumentation. The full locked workspace/all-features/all-targets run passes (4,916 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace line coverage is 56,241/58,703 (95.81%), with 2,462 executable lines missed; project-wide 100% remains open.

NPN ServerHello coverage now records the existing parser cases under LLVM instrumentation and adds explicit tests for a truncated extension-length field, an extension block exceeding its handshake, an ignored unknown extension, and an oversized session ID. The full locked workspace/all-features/all-targets run passes (4,916 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace line coverage is 56,245/58,703 (95.81%), with 2,458 executable lines missed; project-wide 100% remains open.

MX command coverage now evaluates the example development policy through the aggregate report workflow and verifies result persistence fails before writing when its database config path is missing. The full locked workspace/all-features/all-targets LLVM run passes (4,918 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace line coverage is 56,259/58,703 (95.84%), with 2,444 executable lines missed; project-wide 100% remains open.

MX report tests now also persist aggregated results into a temporary SQLite database and verify that the report receives a stored scan ID. Existing aggregate export and notice tests are now attributed under LLVM coverage. The full locked workspace/all-features/all-targets run passes (4,919 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace line coverage is 56,264/58,703 (95.85%), with 2,439 executable lines missed; project-wide 100% remains open.

Opossum coverage now includes STARTTLS option configuration and the control-handshake path for a closed local endpoint; existing probe and result tests are attributed under LLVM coverage. The full locked workspace/all-features/all-targets run passes (4,920 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets). Workspace line coverage is 56,274/58,703 (95.86%), with 2,429 executable lines missed; project-wide 100% remains open.

Scan comparison formatter tests now cover JSON/text dispatch, unsupported formats, missing scan IDs, optional rating/certificate fields, all change sections, long lists, and long rationales. The full locked workspace/all-features/all-targets LLVM run passes (4,923 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets) and measures 56,287/58,703 lines covered (95.88%), with 2,416 missed; project-wide 100% remains open.

Multi-IP terminal formatting now tests formatter write failures at each output position, missing and available per-IP metadata, and the empty session-resumption inconsistency. The same full locked workspace/all-features/all-targets run passes (4,923 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets) and measures 56,323/58,702 lines covered (95.95%), with 2,379 missed; project-wide 100% remains open.

HTTP/3 error classification now has a loopback test for request-construction and timeout failures. The full locked workspace/all-features/all-targets LLVM run passes (4,924 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets) and measures 56,324/58,702 lines covered (95.95%), with 2,378 missed; project-wide 100% remains open.

Scan comparison rendering now also exercises absent preferred-protocol and certificate details. The full locked workspace/all-features/all-targets LLVM run passes (4,924 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets) and measures 56,326/58,702 lines covered (95.95%), with 2,376 missed; project-wide 100% remains open.

OCSP missing-status diagnostics remain a single structured warning event and are now attributed as one executable source line by LLVM. The full locked workspace/all-features/all-targets LLVM run passes (4,924 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets) and measures 56,326/58,699 lines covered (95.96%), with 2,373 missed; project-wide 100% remains open.

WebSocket receive-task failures now share explicit structured logging helpers; tests verify panic and cancellation error codes and scan correlation. The full locked workspace/all-features/all-targets LLVM run passes (4,925 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets) and measures 56,339/58,707 lines covered (95.97%), with 2,368 missed; project-wide 100% remains open.

Padding Oracle 2016 result mapping now has direct tests for confirmed, inconclusive, and clean outcomes, including severity and CVE/CWE metadata. The full locked workspace/all-features/all-targets LLVM run passes (4,926 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets) and measures 56,353/58,712 lines covered (95.98%), with 2,359 missed; project-wide 100% remains open.

SSLv2 loopback probes now cover empty EOF, partial response, and non-SSLv2 record outcomes. The full locked workspace/all-features/all-targets LLVM run passes (4,927 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets) and measures 56,354/58,712 lines covered (95.98%), with 2,358 missed; project-wide 100% remains open.

SSLv2 and legacy TLS probes now verify that failed RDP preambles return inconclusive results. The full locked workspace/all-features/all-targets LLVM run passes (4,928 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets) and measures 56,360/58,712 lines covered (95.99%), with 2,352 missed; project-wide 100% remains open.

SSLv2 probes now cover three-byte records without a message type, and TLS 1.0 now verifies an inconclusive outcome when STARTTLS negotiation fails. The full locked workspace/all-features/all-targets LLVM run passes (4,928 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets) and measures 56,376/58,712 lines covered (96.02%), with 2,336 missed; project-wide 100% remains open.

Coverage builds now prevent inlining the SSLv2 and legacy TLS probes so LLVM attributes their error paths to the probe; loopback tests also cover clean peer closure and oversized legacy-probe SNI. The full locked workspace/all-features/all-targets LLVM run passes (4,930 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets) and measures 56,377/58,712 lines covered (96.02%), with 2,335 missed; project-wide 100% remains open.

Legacy TLS loopback coverage now includes oversized and truncated records plus a server that does not respond before the read timeout. The full locked workspace/all-features/all-targets LLVM run passes (4,932 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets) and measures 56,378/58,712 lines covered (96.02%), with 2,334 missed; project-wide 100% remains open.

Monitor command coverage now exercises startup with invalid concurrency settings and confirms initialization returns an error before the daemon starts. The full locked workspace/all-features/all-targets LLVM run passes (4,933 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets) and measures 56,379/58,712 lines covered (96.03%), with 2,333 missed; project-wide 100% remains open.

The monitor startup failure test now runs with an INFO-level tracing subscriber enabled. The full locked workspace/all-features/all-targets LLVM run passes (4,933 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets) and measures 56,380/58,712 lines covered (96.03%), with 2,332 missed; two source lines in the monitor-start logging macro remain uncovered, and project-wide 100% remains open.

Mass-scan completion logging now places the already-tested structured success event on one source line, allowing LLVM line coverage to attribute the event consistently. The full locked workspace/all-features/all-targets LLVM run passes (4,933 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets); measured coverage is 56,379/58,708 lines (96.03%), with 2,329 missed. Project-wide 100% remains open.

Monitor startup coverage now parses both the command-start and configuration-failure JSON events. The full locked workspace/all-features/all-targets LLVM run passes (4,933 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets); `commands/monitor.rs` and `commands/mass_scan.rs` have no uncovered lines, and workspace coverage is 56,380/58,706 (96.04%), with 2,326 missed. Project-wide 100% remains open.

Dashboard summary coverage now exercises and verifies propagation of an invalid score in a historical scan when the latest scan is valid. The full locked workspace/all-features/all-targets LLVM run passes (4,934 main-crate tests, 11 ignored, plus enabled integration, workspace, and benchmark targets) and measures 56,398/58,723 lines covered (96.04%), with 2,325 missed; project-wide 100% remains open.

The existing TLS listener rejection test verifies that malformed client handshakes emit the structured `api.tls_listener.handshake_rejected` event. Keeping its `tracing` callsite on one source line lets LLVM attribute the executed event consistently; the full locked workspace/all-features/all-targets run passes (4,934 main-crate tests, 11 ignored, plus enabled workspace targets) and measures 56,397/58,720 lines covered (96.04%), with 2,323 missed. Project-wide 100% remains open.

Scan failure finalization now shares one retry/dead-letter path when the final status is absent or not cancelled, while preserving the explicit cancellation outcome. A new test verifies that status lookup errors remain sanitized and a retry is still scheduled. The full locked workspace/all-features/all-targets LLVM run passes (4,935 main-crate tests, 11 ignored, plus enabled workspace targets) and measures 56,392/58,706 lines covered (96.06%), with 2,314 missed. Project-wide 100% remains open.

Scan finalization now has a deterministic regression test for successful work that races with cancellation; it verifies cancellation remains the published outcome, completion metrics stay unchanged, and the structured cancellation event is emitted. The full locked workspace/all-features/all-targets LLVM run passes (4,936 main-crate tests, 11 ignored, plus enabled workspace targets) and measures 56,396/58,706 lines covered (96.07%), with 2,310 missed. Project-wide 100% remains open.

Persistence failures in both success and failure outcomes after a cancellation race now have direct tests for their structured error events, error codes, and secret redaction. The full locked workspace/all-features/all-targets LLVM run passes (4,937 main-crate tests, 11 ignored, plus enabled workspace targets) and measures 56,399/58,706 lines covered (96.07%), with 2,307 missed. Project-wide 100% remains open.

Scan-session panics now have end-to-end executor coverage: the panic is recorded with a static diagnostic code, the job is retried, and the original panic text is not logged. The cancellation finalizer also verifies its panic join-error event and cancelled progress outcome. The full locked workspace/all-features/all-targets LLVM run passes (4,938 main-crate tests, 11 ignored, plus enabled workspace targets) and measures 56,402/58,706 lines covered (96.08%), with 2,304 missed. Project-wide 100% remains open.

Scan executor requeue failures during shutdown and semaphore closure now have structured-event tests that verify safe error codes and redact private queue details. Both focused tests and the full locked workspace/all-features/all-targets LLVM run pass (4,940 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage is 56,405/58,706 lines (96.08%), with 2,301 missed; project-wide 100% remains open.

Scan executor status polling now verifies repeated queue failures are rate-limited, backend details stay redacted, and a successful scan still completes when final status lookup fails. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,941 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage is 56,408/58,706 lines (96.09%), with 2,298 missed; project-wide 100% remains open.

RIPEstat lookup tests now capture structured success and HTTP-failure events from local fixtures, including prefix count and safe error context. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,942 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage is 56,405/58,696 lines (96.10%), with 2,291 missed; project-wide 100% remains open.

The API health-server test now parses and verifies the structured listening event, including its bound address and HTTP transport, while confirming graceful shutdown. The full locked workspace/all-features/all-targets LLVM run passes (4,942 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage is 56,404/58,692 lines (96.10%), with 2,288 missed; project-wide 100% remains open.

API shutdown-signal mapping now has tests for a real signal name and a failed signal wait; the structured warning uses a static error code and omits the underlying error text. The focused case and full locked workspace/all-features/all-targets LLVM run pass (4,943 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage is 56,414/58,689 lines (96.12%), with 2,275 missed; project-wide 100% remains open.

API TLS configuration now tests rejection of a cryptographic provider with no compatible cipher suites; production continues to use the ecosystem's default provider. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,944 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage is 56,423/58,697 lines (96.13%), with 2,274 missed; project-wide 100% remains open.

The API job-retention loop now has a deterministic short-interval test for removed jobs, an empty cleanup, queue failure redaction, and shutdown. Production retains its one-hour interval. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,945 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage is 56,439/58,702 lines (96.14%), with 2,263 missed; project-wide 100% remains open.

API background-task shutdown and drop-cleanup callsites are now attributed under LLVM coverage using the existing tests for cancelled/panicked tasks and graceful/fallback shutdown. The full locked workspace/all-features/all-targets LLVM run passes (4,945 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage is 56,439/58,695 lines (96.16%), with 2,256 missed; project-wide 100% remains open.

ASN input expansion now has an end-to-end success test against a local RIPEstat fixture, covering the conversion from an ASN to its returned network list without external access. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,946 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage is 56,451/58,702 (96.17%), with 2,251 missed; project-wide 100% remains open.

`cargo audit` findings RUSTSEC-2026-0649, RUSTSEC-2026-0650, and RUSTSEC-2026-0659 for `serde_json 1.0.149` are fixed by locking `serde_json 1.0.157`. A post-update audit reports no vulnerable advisories; it still reports `chrono 0.4.44` as unmaintained (RUSTSEC-2026-0543), including through SQLx. The full locked workspace/all-features/all-targets LLVM run passes at 96.17% (56,451/58,702); project-wide 100% coverage remains open.

TLS key-exchange group probing now tests the OpenSSL failure path for an unusable cipher list and records it as inconclusive. The focused case and full locked workspace/all-features/all-targets LLVM run pass (4,947 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage is 56,466/58,713 (96.17%), with 2,247 missed; project-wide 100% remains open.

Policy parser tests now cover unavailable inheritance sources, malformed document shape, base-path resolution, undersized certificate keys, invalid grades, and blank exception approvers. The full locked workspace/all-features/all-targets LLVM run passes (4,951 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage is 56,484/58,713 (96.20%), with 2,229 missed; project-wide 100% remains open.

MX post-processing now tests skipping a duplicate aggregate JSON export and rendering the stored-scan notice and export spacing after a CSV artifact is written. The full locked workspace/all-features/all-targets LLVM run passes (4,952 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage is 56,487/58,713 (96.21%), with 2,226 missed; project-wide 100% remains open.

MX command exit mapping now has a direct test for `--fail-on` when a confirmed finding meets the configured severity and when no threshold is configured. The full locked workspace/all-features/all-targets LLVM run passes (4,953 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage is 56,495/58,720 (96.21%), with 2,225 missed; project-wide 100% remains open.

Executor finalization now verifies that a successful scan still publishes completed progress when the queue status lookup fails. The focused case and full locked workspace/all-features/all-targets LLVM run pass (4,954 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage is 56,496/58,720 (96.21%), with 2,224 missed; project-wide 100% remains open.

Client simulation now tests the default TLS version selection and ECDSA P-521/SHA-512 certificate reporting using local fixtures. The focused simulator suite and full locked workspace/all-features/all-targets LLVM run pass (4,956 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage is 56,499/58,720 lines (96.22%), with 2,221 missed; project-wide 100% remains open.

Cipher preference probing now has a loopback test for stable server-selected ciphers in original, reversed, and rotated offers, with DEBUG tracing enabled for its structured probe events. The TLS 1.0 BEAST fixture also sets OpenSSL security level 0 locally so current OpenSSL can exercise the legacy handshake. The locked full workspace/all-features/all-targets LLVM run passes (4,957 main-crate tests, 11 ignored, plus enabled workspace targets): 56,499/58,693 lines (96.26%), with 2,194 missed; project-wide 100% remains open.

Vulnerability scan setup now tests multi-IP and STARTTLS configuration propagation, fast-mode expected checks, and all summary severity and incomplete-run output. The focused vulnerability facade suite and full locked workspace/all-features/all-targets LLVM run pass (4,958 main-crate tests, 11 ignored, plus enabled workspace targets): 56,510/58,693 lines (96.28%), with 2,183 missed; project-wide 100% remains open.

The local advanced-certificate fixture now explicitly enables TLS 1.3 and exercises the successful certificate-compression handshake, alongside its existing TLS 1.2 and handshake-failure coverage. The full locked workspace/all-features/all-targets LLVM run passes (4,958 main-crate tests, 11 ignored, plus enabled workspace targets): 56,512/58,693 lines (96.28%), with 2,181 missed; project-wide 100% remains open.

The cipher tester now has a loopback test that validates the RDP X.224 preamble and completes the subsequent TLS ClientHello/ServerHello exchange. The full locked workspace/all-features/all-targets LLVM coverage run passes; total line coverage is 56,515/58,693 (96.29%), with 2,178 lines missed. Project-wide 100% remains open.

Feature detection now has an end-to-end loopback regression for a TLS alert where a `ServerHello` was expected; the probe reports an unknown feature result instead of propagating a parse error. The full locked workspace/all-features/all-targets LLVM run passes. Total line coverage remains 56,515/58,693 (96.29%), with 2,178 lines missed, since the parse-failure line was already reached by another route; project-wide 100% remains open.

RIPEstat HTTP client creation now has a focused error-mapping helper and a deterministic test using an invalid TLS backend configuration. The locked full workspace/all-features/all-targets LLVM run passes (4,972 main-crate tests, 11 ignored, plus enabled workspace targets): 56,521/58,696 lines (96.29%), with 2,175 missed. The ASN/CIDR file has no uncovered executable lines in the generated LCOV report; project-wide 100% remains open.

CLI validation tests now exercise the `--scan-all-ips`/`--first-ip-only` conflict and the rejection of `--xmpphost` when STARTTLS is configured for SMTP. The full locked workspace/all-features/all-targets LLVM run passes (4,972 main-crate tests, 11 ignored, plus enabled workspace targets): 56,521/58,696 lines (96.29%), with 2,175 missed. These cases confirm the error outcomes but do not change LLVM's line total; project-wide 100% remains open.

Policy parsing now has a valid-input case combining a prohibited signature algorithm with a correctly formatted exception expiry date, complementing the existing rejection tests. The full locked workspace/all-features/all-targets LLVM run passes (4,973 main-crate tests, 11 ignored, plus enabled workspace targets): coverage remains 56,521/58,696 lines (96.29%), with 2,175 missed. LLVM attributes the two relevant source locations to block-closing lines, so these assertions add behavior coverage without changing the line score; 100% remains open.

The scan-phase span declaration is kept on one source line so LLVM attributes its structured `phase`, `outcome`, and `duration_ms` fields to the exercised code. The existing span test verifies those fields and confirms the raw error detail stays redacted. The locked full workspace/all-features/all-targets LLVM run passes (4,973 main-crate tests, 11 ignored, plus enabled workspace targets): 56,520/58,693 lines (96.30%), with 2,173 missed; project-wide 100% remains open.

The executor now has a deterministic queue-panic test that verifies a panicked job task is reported as a structured `scan_job.task.join_failed` event with `error_code=task_panicked`, then confirms shutdown remains responsive. The locked full workspace/all-features/all-targets LLVM run passes (4,974 main-crate tests, 11 ignored, plus enabled workspace targets): 56,524/58,693 lines (96.30%), with 2,169 missed; project-wide 100% remains open.

Dashboard generation now has an SQLite-backed end-to-end test that verifies rating, vulnerability, protocol, cipher-strength, issue, and summary aggregation from persisted scan details. Test harness lines remain excluded from the LLVM total, consistent with the coverage convention. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,964 main-crate tests, 11 ignored, plus enabled workspace targets): 56,507/58,676 lines (96.30%), with 2,169 missed; project-wide 100% remains open.

Dashboard SQLite query failures now have deterministic coverage for the vulnerability, protocol, and cipher detail repositories, checking that each operation retains its diagnostic context. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,965 main-crate tests, 11 ignored, plus enabled workspace targets): 56,510/58,676 lines (96.31%), with 2,166 missed; project-wide 100% remains open.

Dashboard percentages now divide only inside non-empty distribution entries; their totals are sums of positive counts, so the former zero-total fallback was unreachable. The aggregation test asserts the resulting percentages. The focused dashboard suite and full locked workspace/all-features/all-targets LLVM run pass (4,965 main-crate tests, 11 ignored, plus enabled workspace targets): 56,507/58,670 lines (96.31%), with 2,163 missed; project-wide 100% remains open.

The CT log client now has a loopback test proving that a chunked entries response without `Content-Length` is stopped after crossing the 50 MiB body limit. The focused case and full locked workspace/all-features/all-targets LLVM run pass (4,966 main-crate tests, 11 ignored, plus enabled workspace targets): 56,511/58,670 lines (96.32%), with 2,159 missed; project-wide 100% remains open.

CT log URL tests now assert the exact rejection for non-HTTP schemes and malformed URLs, and cover percent-encoded private IP normalization after URL parsing. The focused validation cases and full locked workspace/all-features/all-targets LLVM run pass (4,966 main-crate tests, 11 ignored, plus enabled workspace targets): 56,523/58,670 lines (96.34%), with 2,147 missed; project-wide 100% remains open.

The CT client creation test now exercises its `Default` implementation as well as successful construction. The focused case and full locked workspace/all-features/all-targets LLVM run pass (4,966 main-crate tests, 11 ignored, plus enabled workspace targets): 56,525/58,670 lines (96.34%), with 2,145 missed; project-wide 100% remains open.

CT log URL validation now also tests an invalid API path; the complete `src/ct_logs/client.rs` file reaches 100% line coverage in the merged LLVM report. The focused case and full locked workspace/all-features/all-targets LLVM run pass (4,966 main-crate tests, 11 ignored, plus enabled workspace targets): 56,527/58,670 lines (96.35%), with 2,143 missed; project-wide 100% remains open.

Multi-IP terminal output now covers successful scans with no optional rating, cipher, or certificate details, reaching 100% line coverage for `src/output/multi_ip_terminal.rs`. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,967 main-crate tests, 11 ignored, plus enabled workspace targets): 56,531/58,670 lines (96.35%), with 2,139 missed; project-wide 100% remains open.

Dashboard aggregation now verifies that unpersisted scans without database IDs are skipped by the vulnerability, protocol, cipher, and issue queries. Issue ordering no longer compares first/last-seen dates after unique titles, since those fields cannot break a tie. The focused case and full locked workspace/all-features/all-targets LLVM run pass (4,968 main-crate tests, 11 ignored, plus enabled workspace targets): 56,534/58,668 lines (96.36%), with 2,134 missed; project-wide 100% remains open.

Dashboard summary tests now cover invalid scores in both historical and latest scans, including failure at the latest-score calculation. The focused case and full locked workspace/all-features/all-targets LLVM run pass (4,968 main-crate tests, 11 ignored, plus enabled workspace targets): 56,535/58,668 lines (96.36%), with 2,133 missed; project-wide 100% remains open.

Vulnerability summary output now has an assertion for every severity and for inconclusive and not-executed review notices. The focused test and full locked workspace/all-features/all-targets LLVM run pass (4,969 main-crate tests, 11 ignored, plus enabled workspace targets): total line coverage remains 56,534/58,668 (96.36%), with 2,134 missed; project-wide 100% remains open.

The scan executor no longer has an unreachable special case for a cancelled join: its only internal abort is consumed by the cancellation-poll path, while any join error reaching the normal select path is logged and finalized as a failure. The cancellation and panic regressions plus the full locked workspace/all-features/all-targets LLVM run pass (4,969 main-crate tests, 11 ignored, plus enabled workspace targets): 56,534/58,665 lines (96.37%), with 2,131 missed; project-wide 100% remains open.

Dashboard serialization now propagates the original serde error through `TlsError`, and the dashboard integration test verifies both pretty and compact JSON output. The focused case and full locked workspace/all-features/all-targets LLVM run pass (4,969 main-crate tests, 11 ignored, plus enabled workspace targets): 56,535/58,665 lines (96.37%), with 2,130 missed; project-wide 100% remains open.

CLI validation now tests accepted `--scan-all-ips` and XMPP host combinations, and coverage attribution for the CLI and policy validators is kept out of line in nightly coverage builds. The locked full workspace/all-features/all-targets LLVM run passes (4,970 main-crate tests, 11 ignored, plus enabled workspace targets): 56,536/58,665 lines (96.37%), with 2,129 missed; project-wide 100% remains open.

The system CRL resolver now has a deterministic test for propagating malformed-host lookup errors. The full locked workspace/all-features/all-targets LLVM run passes (4,971 main-crate tests, 11 ignored, plus enabled workspace targets): 56,537/58,665 lines (96.37%), with 2,128 missed; project-wide 100% remains open.

Padding Oracle CBC connector configuration failures now have a deterministic test proving the error propagates before the handshake probe runs. The full locked workspace/all-features/all-targets LLVM run passes (4,972 main-crate tests, 11 ignored, plus enabled workspace targets): 56,546/58,674 lines (96.37%), with 2,128 missed; project-wide 100% remains open.

The Padding Oracle blocking-task error mapper now has a deterministic cancellation test asserting that its operation context is retained. The full locked workspace/all-features/all-targets LLVM run passes (4,973 main-crate tests, 11 ignored, plus enabled workspace targets): 56,546/58,674 lines (96.37%), with 2,128 missed; project-wide 100% remains open.

Scan executor join-set handling now shares one error-reporting path, and successful finalization marks a job complete in one place whether or not its status lookup succeeds. The full locked workspace/all-features/all-targets LLVM run passes (4,973 main-crate tests, 11 ignored, plus enabled workspace targets): 56,550/58,676 lines (96.38%), with 2,126 missed; project-wide 100% remains open.

Revocation HTTP validation now has a deterministic regression test confirming DNS resolution errors propagate through the URL-validation boundary. The focused test, formatting check, and full locked workspace/all-features/all-targets LLVM run pass (4,983 main-crate tests, 11 ignored, plus enabled workspace targets): 56,639/58,697 lines (96.49%), with 2,058 missed; project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-after-revocation-dns.json`.

DROWN now also has a separately instrumented loopback test that drives both public SSLv2 probes through real TCP streams. The focused test, formatting check, and full locked workspace/all-features/all-targets LLVM run pass (4,984 main-crate tests, 11 ignored, plus enabled workspace targets): 56,680/58,738 lines (96.496305%), with 2,058 missed. LLVM still reports 43/44 lines for `src/vulnerabilities/drown/read_io.rs`; the full report exposes unexecuted generic instantiations, so project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-after-drown-unit-production.json`.

Reverse PTR now has an instrumented local-DNS test for public lookup, batch lookup, and IPv4/IPv6 forward confirmation paths. The focused test, formatting check, and full locked workspace/all-features/all-targets LLVM run pass (4,985 main-crate tests, 11 ignored, plus enabled workspace targets): 56,745/58,803 lines (96.500179%), with 2,058 missed; `src/utils/reverse_ptr.rs` reports 228/230 lines. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-after-reverse-ptr-instrumented.json`.

MX compliance and policy evaluation now share one lazily built assessment, and deterministic tests cover both provider error paths. Focused tests, formatting, and the full locked workspace/all-features/all-targets LLVM run pass (4,986 main-crate tests, 11 ignored, plus enabled workspace targets): 56,758/58,808 lines (96.514080%), with 2,050 missed; `src/commands/mx_test.rs` is 162/162 lines (100%). Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-after-mx-error-paths.json`.

CRIME TLS record-reader tests now cover scripted complete and oversized records, partial EOF, and timeout outcomes. The full locked workspace/all-features/all-targets LLVM run with the CI PostgreSQL fixture and serialized Rust tests passes (4,988 main-crate tests, 11 ignored, plus enabled workspace targets): 56,766/58,808 lines (96.527683%), with 2,042 missed; `src/vulnerabilities/crime/read_io.rs` is 43/43 lines (100%). Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-after-crime-reader-postgres.json`.

The system revocation URL resolver now has a coverage-instrumented test for a public IP literal, confirming its built-in resolver path works without external DNS. The full locked workspace/all-features/all-targets LLVM run with the CI PostgreSQL fixture and serialized Rust tests passes (5,000 main-crate tests discovered, 11 ignored, plus enabled workspace targets): 56,766/58,808 lines (96.527683%), with 2,042 missed; `src/certificates/revocation/http.rs` remains 141/142 lines. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-after-revocation-system-resolver.json`.

TLS feature detection now explicitly tests a truncated ServerHello header and confirms it is treated as an unknown response. The full locked workspace/all-features/all-targets LLVM run with the CI PostgreSQL fixture and serialized Rust tests passes (5,000 main-crate tests discovered, 11 ignored, plus enabled workspace targets): 56,766/58,808 lines (96.527683%), with 2,042 missed; `src/protocols/tester/feature_detection.rs` remains 232/233 lines. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-after-truncated-server-hello.json`.

Delegated-credential TLS parsing now uses direct offset addition for its 16-bit record length and 24-bit handshake length. Those wire bounds plus a valid slice offset make `usize` overflow impossible on supported 32-bit and 64-bit Rust targets, so the former overflow-error closures were unreachable. The focused truncated-record/message test and the full locked workspace/all-features/all-targets LLVM run with the CI PostgreSQL fixture and serialized Rust tests pass (4,989 passed, 11 ignored, plus enabled workspace targets): 56,764/58,802 lines (96.534131%), with 2,038 missed; `src/certificates/advanced.rs` is 702/740 lines. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-after-bounded-handshake-lengths.json`.

ClientHello capture parsing now relies on its 8-, 16-, and 24-bit wire length bounds for offset arithmetic while retaining all input-slice boundary checks. Its 22 focused parser tests and the full locked workspace/all-features/all-targets LLVM run with the CI PostgreSQL fixture and serialized Rust tests pass (4,989 passed, 11 ignored, plus enabled workspace targets): 56,761/58,781 lines (96.563515%), with 2,020 missed; `src/fingerprint/client_hello_capture.rs` is 375/395 lines. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-after-client-hello-length-bounds.json`.

The local TLS 1.0 BEAST test fixture now switches accepted sockets to blocking mode before OpenSSL performs its handshake, avoiding intermittent `WouldBlock` failures when a listener's nonblocking flag is inherited. The focused test passed three consecutive runs.

GREASE response parsing now adds the 16-bit TLS record length directly to the fixed header size; the wire bound prevents overflow, and the buffer-size rejection remains intact. Its 15 focused tests and the full locked workspace/all-features/all-targets LLVM run with the CI PostgreSQL fixture and serialized Rust tests pass (4,989 passed, 11 ignored, plus enabled workspace targets): 56,757/58,773 lines (96.569854%), with 2,016 missed; `src/vulnerabilities/grease/client_hello.rs` is 226/247 lines. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-after-grease-record-length.json`.

Revocation status orchestration now has deterministic tests for successful OCSP results and successful CRL fallback after OCSP failure, including assertions that the fallback order is preserved. The full locked workspace/all-features/all-targets LLVM run with the CI PostgreSQL fixture and serialized Rust tests passes (4,998 main-crate tests, 11 ignored, plus enabled workspace targets): 56,800/58,744 lines (96.690726%), with 1,944 missed; project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-after-revocation-orchestration.json`.

OCSP OpenSSL error conversion now keeps operation and DER context through shared helpers, and the unexpected certificate status warning has a direct test with WARN logging enabled. The focused case and full locked workspace/all-features/all-targets LLVM run with the CI PostgreSQL fixture and serialized Rust tests pass (5,000 main-crate tests, 11 ignored, plus enabled workspace targets): 56,833/58,734 lines (96.763374%), with 1,901 missed; `src/certificates/revocation/ocsp.rs` has no uncovered lines. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-after-ocsp-status-classification.json`.

ROBOT certificate parsing now shares tested helpers for checked offset sums, uint24 decoding, bounded bytes and slices, and fixed-size TLS record headers. The focused boundary test and full locked workspace/all-features/all-targets LLVM run with the CI PostgreSQL fixture and serialized Rust tests pass (5,001 main-crate tests, 11 ignored, plus enabled workspace targets): 56,880/58,753 lines (96.812078%), with 1,873 missed; the ROBOT certificate parser is at 136/143 lines (95.1%). Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-after-robot-parser-helpers.json`.

ROBOT certificate parsing now exercises malformed fixed-size headers, OpenSSL public-key conversion failures, and out-of-range modulus lengths through the same helpers used by production. The focused boundary test and full locked workspace/all-features/all-targets LLVM run pass (5,001 main-crate tests, 11 ignored, plus enabled workspace targets): 56,899/58,765 lines (96.824641%), with 1,866 missed; `src/vulnerabilities/robot/certificate.rs` is 155/155 lines. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-after-robot-parser-errors.json`.

CRIME TLS compression and SPDY/NPN ServerHello parsing now has loopback-free coverage for short headers, invalid record/handshake/extension bounds, malformed NPN protocol lengths, and the structured compression classification event. The focused parser tests and full locked workspace/all-features/all-targets LLVM run pass (5,003 main-crate tests, 11 ignored, plus enabled workspace targets): 56,906/58,744 lines (96.871170%), with 1,838 missed; `src/vulnerabilities/crime/server_hello.rs` is 108/108 lines. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-after-crime-server-hello-final.json`.

Renegotiation ServerHello parsing now checks short session-ID and extension offsets directly, while using bounded integer arithmetic for TLS length fields. Its focused malformed-input tests and the full locked workspace/all-features/all-targets LLVM run pass (5,003 main-crate tests, 11 ignored, plus enabled workspace targets): 56,905/58,718 lines (96.912361%), with 1,813 missed; `src/protocols/renegotiation/server_hello.rs` is 85/85 lines. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-after-renegotiation-server-hello.json`.

Certificate-change detection now covers signature-algorithm changes, removed SANs, shortened expirations, empty severity selection, and default construction; the unparseable-date warning remains verified for redaction. The focused detector suite and full locked workspace/all-features/all-targets LLVM run pass (5,007 main-crate tests, 11 ignored, plus enabled workspace targets): 56,929/58,713 lines (96.961491%), with 1,784 missed; `src/monitor/detector.rs` is 141/141 lines. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-after-monitor-detector.json`.

Certificate validation now has an integrated test for loading an additional PEM CA, initializing platform trust stores, and returning platform trust diagnostics for a non-empty chain. The focused test and full locked workspace/all-features/all-targets LLVM coverage run pass (5,011 main-crate tests, 11 ignored, plus enabled workspace targets): 56,969/58,713 lines (97.029619%), with 1,744 missed; project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-platform-trust.json`.

Certificate trust-chain coverage now exercises trusted-issuer signature mismatch, malformed signature DER, and strict rejection when the leaf DER is unavailable. The impossible short-window fallback was removed from the fixed two-certificate window. Focused trust-chain tests and the full locked workspace/all-features/all-targets LLVM run pass (5,014 main-crate tests, 11 ignored, plus enabled workspace targets): 56,997/58,713 lines (97.077308%), with 1,716 missed; `src/certificates/validator/trust_chain.rs` is 208/208 lines. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-trust-chain-branches.json`.

SQLite migration filename validation now has a deterministic test for non-UTF-8 paths, using an in-memory path so it works even on filesystems that reject such filenames. The focused case and full locked workspace/all-features/all-targets LLVM run pass (5,015 main-crate tests, 11 ignored, plus enabled workspace targets): 57,000/58,712 lines (97.084071%), with 1,712 missed; project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-migration-filename.json`.

Platform trust-store coverage now exercises real signed chains, exact trusted-root identity, missing and malformed signature data, and successful recognition of an embedded trusted root across platform stores. The focused trust-store suite and full locked workspace/all-features/all-targets LLVM run pass (5,017 main-crate tests, 11 ignored, plus enabled workspace targets): 57,010/58,712 lines (97.101104%), with 1,702 missed; `src/certificates/trust_stores.rs` is 262/290 lines. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-platform-root-signatures.json`.

Delegated-credential verification now has an external API test that builds a TLS 1.3 CertificateEntry inside a TLS record, verifies RSA PKCS#1 and RSA-PSS signatures, and rejects tampering. The locked full workspace/all-features/all-targets LLVM run passes (5,030 main-crate tests, 11 ignored, plus enabled workspace targets): 57,010/58,712 lines (97.101104%), with 1,702 missed; `src/certificates/advanced.rs` is 702/740 lines. The focused integration and TLS-record parser tests also pass. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-advanced-integration.json`.

ServerHello capture now verifies successful local TLS records in both synchronous and asynchronous paths and confirms that empty address lists fail before network activity. The focused capture suite and full locked workspace/all-features/all-targets LLVM run pass (5,021 main-crate tests, 11 ignored, plus enabled workspace targets): 57,018/58,712 lines (97.114730%), with 1,694 missed; `src/fingerprint/capture_server.rs` is 235/268 lines. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-serverhello-capture.json`.

ServerHello capture tests now cover truncated synchronous and asynchronous records plus asynchronous connection refusal; ClientHello length fields are patched through the offsets reserved during construction, removing impossible missing-slice branches. The 14 focused capture tests and full locked workspace/all-features/all-targets LLVM run pass (5,024 main-crate tests, 11 ignored, plus enabled workspace targets): 57,024/58,707 lines (97.133221%), with 1,683 missed; `src/fingerprint/capture_server.rs` is 242/263 lines. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-serverhello-errors.json`.

TLS_FALLBACK_SCSV loopback coverage now exercises an endpoint that accepts an inappropriate fallback and verifies both the vulnerable result and structured per-address outcome event. The focused case and full locked workspace/all-features/all-targets LLVM run pass (5,025 main-crate tests, 11 ignored, plus enabled workspace targets): 57,024/58,707 lines (97.133221%), with 1,683 missed; this addition did not change the aggregate line count. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-scsv-vulnerable.json`.

HTTP/3 ALPN probing now has a loopback test for a closed UDP destination and confirms the probe returns `Inconclusive` without an external service. The focused case and full locked workspace/all-features/all-targets LLVM run pass (5,026 main-crate tests, 11 ignored, plus enabled workspace targets): 57,022/58,707 lines (97.129814%), with 1,685 missed. Full-run coverage varied by three lines in `src/monitor/daemon.rs` from the preceding run, so repeatability remains under investigation; project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-alpn-http3.json`.

The monitor lifecycle test now allows the initial scan-loop tick to run before requesting shutdown, stabilizing its coverage under the serialized full suite. Focused lifecycle coverage and the full locked workspace/all-features/all-targets LLVM run pass (5,026 main-crate tests, 11 ignored, plus enabled workspace targets): 57,025/58,707 lines (97.134924%), with 1,682 missed; `src/monitor/daemon.rs` is consistently 362/395 lines across the two latest runs. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-monitor-stable.json`.

Session-resumption quick probing now explicitly verifies that a target with no resolved addresses returns the unknown result without dialing a host. The focused case and full locked workspace/all-features/all-targets LLVM run pass (5,026 main-crate tests, 11 ignored, plus enabled workspace targets): 57,025/58,707 lines (97.134924%), with 1,682 missed; the full aggregate remained unchanged. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-session-no-addresses.json`.

Cipher probing now tests the all-IP no-address result and verifies that a TLS alert is a conclusive rejection while an unrelated record is an error. Both focused tests and the full locked workspace/all-features/all-targets LLVM run pass (5,029 main-crate tests, 11 ignored, plus enabled workspace targets): 57,030/58,707 lines (97.143441%), with 1,677 missed; `src/ciphers/tester/handshake_io.rs` is 170/203 lines. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-handshake-io.json`.

Cipher alert and malformed-record tests now exercise the multi-IP aggregation path, checking that a definitive alert is unsupported while unexpected record content remains an error. The focused case and full locked workspace/all-features/all-targets LLVM run pass (5,029 main-crate tests, 11 ignored, plus enabled workspace targets): 57,033/58,707 lines (97.148551%), with 1,674 missed; `src/ciphers/tester/handshake_io.rs` is 173/203 lines. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-handshake-io-all-ip.json`.

Cipher probe coverage now includes non-responsive peers and failed SMTP STARTTLS negotiation, confirming timeout and protocol-specific errors propagate from the probe. Both focused tests and the full locked workspace/all-features/all-targets LLVM run pass (5,031 main-crate tests, 11 ignored, plus enabled workspace targets): 57,050/58,707 lines (97.177509%), with 1,657 missed; `src/ciphers/tester/handshake_io.rs` is 191/203 lines. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-handshake-io-network-errors.json`.

BREACH testing now covers three successful TLS connections that each return an empty HTTP response and verifies the aggregate remains inconclusive rather than reporting safety. The focused case and full locked workspace/all-features/all-targets LLVM run pass (5,032 main-crate tests, 11 ignored, plus enabled workspace targets): 57,053/58,707 lines (97.182619%), with 1,654 missed; `src/vulnerabilities/breach.rs` is 167/196 lines. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-breach-empty-response.json`.

BREACH tests now also cover TCP peers that accept all three probes but close during TLS negotiation; those transport failures remain inconclusive. The focused case and full locked workspace/all-features/all-targets LLVM run pass (5,033 main-crate tests, 11 ignored, plus enabled workspace targets): 57,057/58,707 lines (97.189432%), with 1,650 missed; `src/vulnerabilities/breach.rs` is 170/196 lines. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-breach-tls-failures.json`.

Advanced certificate probes now verify that delegated-credential, certificate-compression, and cipher-selection operations reject targets with no resolved addresses. The focused case and full locked workspace/all-features/all-targets LLVM run pass (5,034 main-crate tests, 11 ignored, plus enabled workspace targets): 57,057/58,707 lines (97.189432%), with 1,650 missed. The three early-return source lines are now exercised; the aggregate did not change. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-advanced-no-addresses.json`.

Legacy SSL and cipher-support probes now verify that empty DNS results return `NoSocketAddresses` for both APIs before starting network work. The focused test and full locked workspace/all-features/all-targets LLVM run pass (5,035 main-crate tests, 11 ignored, plus enabled workspace targets): 57,057/58,707 lines (97.189432%), with 1,650 missed; the aggregate remained unchanged. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-network-empty-addresses.json`.

PostgreSQL top-domain queries now have an isolated-schema test for invalid binary domain-name columns in both global and owner-scoped reads. The focused Postgres case and full locked workspace/all-features/all-targets LLVM run pass (5,036 main-crate tests, 11 ignored, plus enabled workspace targets): 57,057/58,707 lines (97.189432%), with 1,650 missed. LLVM still reports the SQLx row-decoding closure regions as uncovered despite the exercised error assertions; project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-postgres-domain-types.json`.

Cipher probe coverage now verifies that any address can establish support after another address fails, while TLS alerts remain unsupported and malformed responses propagate errors. The multi-IP aggregator no longer carries an unreachable final conditional. The full locked workspace/all-features/all-targets LLVM run passes (5,037 main-crate tests, 11 ignored, plus enabled workspace targets): 57,054/58,703 lines (97.190944%), with 1,649 missed; `src/ciphers/tester/handshake_io.rs` is 190/199 lines. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-cipher-any-ip.json`.

Blocking TLS socket conversion now has a local TCP test that verifies read/write timeouts are applied, while LLVM coverage instrumentation keeps the helper from disappearing through inlining. The focused case, formatting check, and full locked workspace/all-features/all-targets run pass (5,038 main-crate tests, 11 ignored, plus enabled workspace targets): 57,055/58,703 lines (97.192648%), with 1,648 missed; `src/utils/network.rs` is 489/528 lines. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-blocking-stream.json`.

ServerHello parsing now uses the 24-bit wire-length bound directly instead of retaining an impossible `usize` overflow branch, with a test for the maximum representable handshake length. The focused test, formatting check, and full locked workspace/all-features/all-targets LLVM run pass (5,038 main-crate tests, 11 ignored, plus enabled workspace targets): 57,056/58,703 lines (97.194351%), with 1,647 missed; `src/protocols/tester/feature_detection.rs` remains 232/233 lines. The aggregate increase came from `src/vulnerabilities/grease/client_hello.rs` (226/247 to 227/247) while this parser's line total stayed unchanged, so the 100% goal remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-feature-length-bounds.json`.

DROWN record-read coverage now assigns the timed read result before classifying it, so LLVM records execution of the read operation separately from its timeout/error match. The focused DROWN reader suite passes (18 tests), and the full locked workspace/all-features/all-targets run passes (5,039 main-crate tests, 11 ignored, plus enabled workspace targets): 57,057/58,704 lines (97.194399%), with 1,647 missed; `src/vulnerabilities/drown/read_io.rs` is 44/45 lines. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-drown-readio-split-binding.json`.

TLS key-exchange group probes now preserve OpenSSL setup failures as inconclusive outcomes through the blocking-task boundary, and tests cover stream-conversion failures and setup-error mapping. The focused group tests and full locked workspace/all-features/all-targets LLVM run pass (5,052 main-crate tests, 11 ignored, plus enabled workspace targets): 57,079/58,724 lines (97.198760%), with 1,645 missed; `src/protocols/groups.rs` measures 223/224 lines. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-groups-nested-setup-errors-confirm.json`.

The public DROWN API now also has an integration test that links the library as an external consumer and drives real loopback SSLv2 records, including a partial-response TCP reset. The two focused integration tests pass; the full locked workspace/all-features/all-targets LLVM run passes with 5,052 main-crate tests and 11 ignored. Global line coverage remains 57,079/58,724 (97.198760%, 1,645 missed); `src/vulnerabilities/drown/read_io.rs` remains 44/45 lines while its generic instantiations improve to 15/16. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-drown-reset-integration.json`.

TLS record length parsing now returns `Option<usize>` because it only accepts a bounded record length and has no I/O error outcome; all five production callers use that contract directly. Boundary tests still pass, and local-server feature-detection tests cover heartbeat support and stalled-server outcomes. The full locked workspace/all-features/all-targets LLVM run passes (5,043 main-crate tests, 11 ignored, plus enabled workspace targets): 57,078/58,724 lines (97.197057%), with 1,646 missed; `src/protocols/tls_record.rs` is 8/8 lines and `src/protocols/tester/feature_detection.rs` remains 232/233. One line in `src/vulnerabilities/grease/client_hello.rs` was covered in the previous full run and missed in this run (227/247 to 226/247), so the aggregate varied by one line. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-tls-record-total-option.json`.

GREASE response reading now tests a TLS alert whose five-byte record header arrives before its payload, verifying the reader continues until the record is complete. The focused case and full locked workspace/all-features/all-targets LLVM run pass (5,043 main-crate tests, 11 ignored, plus enabled workspace targets): 57,079/58,724 lines (97.198760%), with 1,645 missed; `src/vulnerabilities/grease/client_hello.rs` is 227/247 lines. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-grease-fragment-header-full.json`.

Session resumption now isolates initial handshake outcomes so tests can verify that a successful handshake without a resumable session reports unsupported, while connection and handshake errors remain inconclusive. The focused test and full locked workspace/all-features/all-targets LLVM run pass (5,044 main-crate tests, 11 ignored, plus enabled workspace targets): 57,087/58,731 lines (97.200797%), with 1,644 missed; `src/protocols/session_resumption.rs` is 293/332 lines. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-session-no-session-full.json`.

TLS fallback SCSV now exercises the public `test()` success path against a loopback peer that returns a TLS 1.0 ServerHello only for matching ClientHellos; the test verifies the detected maximum version and the inconclusive outcome when only one protocol is supported. The full locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,045 main-crate tests, 11 ignored, plus enabled workspace targets): 57,096/58,731 lines (97.216121%), with 1,635 missed. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-fallback-scsv-public-test-postgres.json`.

TLS fallback SCSV response handling no longer matches an I/O error variant that its record reader cannot return; timeout and empty/truncated responses retain their existing inconclusive handling. The 31 focused SCSV network tests and the full locked workspace/all-features/all-targets LLVM run pass with PostgreSQL enabled (5,045 main-crate tests, 11 ignored, plus enabled workspace targets): 57,102/58,730 lines (97.227993%), with 1,628 missed. `src/protocols/fallback_scsv/network.rs` is now 150/168 lines. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-fallback-scsv-dead-io-branch-postgres.json`.

The public ROBOT probe now tests a target without resolved addresses and verifies its insufficient-sample verdict remains inconclusive. The full locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,046 main-crate tests, 11 ignored, plus enabled workspace targets): 57,104/58,730 lines (97.231398%), with 1,626 missed; `src/vulnerabilities/robot.rs` is 129/158 lines. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-robot-no-address-postgres.json`.

ROBOT test vectors now use their wire type (`u8`) directly, removing an impossible integer-conversion error path. A loopback probe sends an incomplete server handshake and confirms the public result remains inconclusive. The full locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled: 57,103/58,726 lines (97.236318%), with 1,623 missed; project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-robot-missing-sample-postgres.json`.

Cipher preference probing now has a loopback SMTP rejection test for its STARTTLS setup path, verifying the protocol error reaches the caller. The focused test and full locked workspace/all-features/all-targets LLVM run pass (5,059 main-crate tests, 11 ignored, plus enabled workspace targets): 57,114/58,726 lines (97.255049%), with 1,612 missed; `src/ciphers/tester/server_preference.rs` has four missed lines. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-starttls-pref-postgres.json`.

A loopback cipher-preference probe now verifies that a peer withholding ServerHello returns a timeout. The focused test and full locked workspace/all-features/all-targets LLVM run pass (5,060 main-crate tests, 11 ignored, plus enabled workspace targets): 57,117/58,726 lines (97.260157%), with 1,609 missed; `src/ciphers/tester/server_preference.rs` has one missed line. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-pref-timeout-postgres.json`.

Cipher preference rotation now uses `rotate_right(1)` after the existing three-cipher minimum check, removing the impossible empty-vector branch. The focused suite and full locked workspace/all-features/all-targets LLVM run pass (5,060 main-crate tests, 11 ignored, plus enabled workspace targets): 57,116/58,724 lines (97.261767%), with 1,608 missed; `src/ciphers/tester/server_preference.rs` now measures 202/202 lines (100%). Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-pref-rotate-postgres.json`.

`cargo audit` findings for `lettre` are resolved by locking version 0.11.26, the minimum version patched for [RUSTSEC-2026-0665](https://rustsec.org/advisories/RUSTSEC-2026-0665.html), [RUSTSEC-2026-0666](https://rustsec.org/advisories/RUSTSEC-2026-0666.html), [RUSTSEC-2026-0667](https://rustsec.org/advisories/RUSTSEC-2026-0667.html), [RUSTSEC-2026-0668](https://rustsec.org/advisories/RUSTSEC-2026-0668.html), and [RUSTSEC-2026-0669](https://rustsec.org/advisories/RUSTSEC-2026-0669.html). The full locked workspace/all-features/all-targets LLVM run passes with 5,060 main-crate tests and 11 ignored. `cargo audit` now reports only `chrono` as unmaintained; RustSec lists no fixed release, and it remains in the graph through SQLx and the application's date/time use. No vulnerable crates remain in the audit report.

Client simulation now classifies forward secrecy through a small pure helper, with tests for ECDHE, DHE, TLS_AES, TLS_CHACHA20, static RSA, and a missing cipher. The full locked workspace/all-features/all-targets LLVM run passes (5,061 main-crate tests, 11 ignored, plus enabled workspace targets): 57,118/58,725 lines (97.263516%), with 1,607 missed. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-client-sim-forward-secrecy-postgres.json`.

Certificate simulation now also has a generated P-224 certificate case for a valid EC key size outside the recognized P-256/P-384/P-521 set, alongside the existing P-384/P-521 and Ed25519 cases. The full locked workspace/all-features/all-targets LLVM run passes (5,061 main-crate tests, 11 ignored, plus enabled workspace targets): 57,120/58,725 lines (97.266922%), with 1,605 missed. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-client-sim-p224-logged-postgres.json`.

Certificate validator tests now cover nested directories being skipped, complete self-signed chain shape, and the PEM single-certificate fallback when a later PEM block is malformed. The focused validator tests pass (13 tests), and the full locked workspace/all-features/all-targets LLVM run with the PostgreSQL fixture passes (5,063 main-crate tests, 11 ignored, plus enabled workspace targets): 57,123/58,725 lines (97.272031%), with 1,602 missed. `src/certificates/validator/mod.rs` has only the platform-trust error branch uncovered; the rest of the validator file is covered. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-cert-validator-ca-postgres.json`.

Certificate chain validation now tests a malformed-DER path that makes platform trust validation fail while the main validator returns a diagnostic result with an informational issue. The focused test and full locked workspace/all-features/all-targets LLVM run with the PostgreSQL fixture pass (5,064 main-crate tests, 11 ignored, plus enabled workspace targets): 57,138/58,725 lines (97.297573%), with 1,587 missed; `src/certificates/validator/mod.rs` measures 204/204 lines. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-platform-trust-error.json`.

The padding-oracle timing analysis now returns its fixed inconclusive result directly instead of wrapping it in an uninhabited error result. Its 13 focused tests pass (1 ignored), and the full locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,064 main-crate tests, 11 ignored, plus enabled workspace targets). The measured total remains 57,138/58,725 lines (97.297573%); the global target remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-padding-oracle-result.json`.

Certificate pin and fingerprint generation now has deterministic tests for OpenSSL SPKI encoding and SHA-256 failures through extracted result-formatting helpers. The focused fingerprint tests pass (11 tests), and the full locked workspace/all-features/all-targets LLVM run with the PostgreSQL fixture passes (5,066 main-crate tests, 11 ignored, plus enabled workspace targets): 57,159/58,734 lines (97.318419%), with 1,575 missed; `src/certificates/parser/fingerprints.rs` measures 88/88 lines. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-fingerprint-errors.json`.

Platform trust-store coverage now tests unknown self-signed roots, stored intermediate trust anchors, and empty-chain signature verification; the redundant empty-chain error after an explicit emptiness check was removed. The focused trust-store suite passes (15 tests, 1 ignored), and the full locked workspace/all-features/all-targets LLVM run with the PostgreSQL fixture passes (5,069 main-crate tests, 11 ignored, plus enabled workspace targets): 57,173/58,733 lines (97.343912%), with 1,560 missed; `src/certificates/trust_stores.rs` measures 285/289 lines. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-trust-store-gaps.json`.

Trust-store coverage now exercises missing DER, issuer `keyUsage` that forbids certificate signing, and an internal certificate link signed by a different CA key. The focused trust-store suite passes (16 tests, 1 ignored), and the full locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,070 main-crate tests, 11 ignored, plus enabled workspace targets): 57,176/58,733 lines (97.349020%), with 1,557 missed; `src/certificates/trust_stores.rs` measures 288/289 lines. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-trust-signature-rejections-fixed.json`.

WebSocket send-failure tests now run with the captured TRACE subscriber and assert that global and scan-specific disconnect events carry their reason and scan ID. The focused case and the full locked workspace/all-features/all-targets LLVM run pass (5,070 main-crate tests, 11 ignored, plus enabled workspace targets). The aggregate remains 57,176/58,733 lines (97.349020%, 1,557 missed); LLVM does not count the tracing macro bodies as covered line regions, despite the captured events being verified. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-ws-send-events-full.json`.

Cipher-handshake coverage now exercises the public all-IP dispatch with no resolved addresses and the RDP-preface failure when a peer closes before negotiation completes. Both focused tests pass, and the full locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,072 main-crate tests, 11 ignored, plus enabled workspace targets): 57,181/58,733 lines (97.357533%), with 1,552 missed; `src/ciphers/tester/handshake_io.rs` measures 195/199 lines. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-handshake-io-expanded-full.json`.

Cipher-handshake coverage now also exercises all-IP dispatch through the pooled wrapper and a successful SMTP STARTTLS negotiation before the TLS probe. The unreachable full-buffer stop condition in the record reader was removed because oversized declared records already return an error before the buffer can fill. The focused handshake suite passes (14 tests), and the full locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,063 main-crate tests passed, 11 ignored, plus enabled workspace targets): 57,182/58,730 lines (97.364209%), with 1,548 missed; `src/ciphers/tester/handshake_io.rs` now measures 196/196 lines (100%). Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-handshake-io-all-cases-full.json`.

DNS resolution now separates cache-miss lookup from resolver construction so tests can exercise real Hickory queries against a local UDP DNS fixture. Tests cover A/AAAA success, public-address validation, cache insertion, and NXDOMAIN mapping with hostname context; the system resolver construction path is also checked without requiring external DNS. Focused DNS tests and the full locked workspace/all-features/all-targets LLVM run pass with PostgreSQL enabled: 57,198/58,739 lines (97.376530%), with 1,541 missed; `src/utils/network.rs` measures 505/537 lines. Project-wide 100% remains open. Coverage artifacts remain local at `/tmp/cipherrun-cov-network-local-dns-full.json`.

The production hostname-resolution entry point now delegates its cache-miss path through an injectable resolver factory, allowing the local DNS fixture to exercise cache lookup, miss handling, resolver construction, lookup, and result caching together. The focused cache-miss tests pass; the full locked workspace/all-features/all-targets LLVM run also passes with PostgreSQL enabled and measures 57,202/58,746 lines (97.371736%), with 1,544 missed. The denominator increased by seven lines in this refactor, so this is not a global percentage improvement. Project-wide 100% remains open. The report is local at `/tmp/cipherrun-cov-network-factory-full.json`.

`CertificateInventory::load_from_file` now shares its transactional parsing path with an injectable `BufRead` helper. A deterministic failing reader supplies a valid row and then returns an I/O error; the focused test verifies that neither the existing inventory nor partial input is committed. The focused test and full locked workspace/all-features/all-targets LLVM run pass with PostgreSQL enabled: 57,209/58,753 lines (97.372049%), with 1,544 missed. The global missed-line count is unchanged; the project-wide 100% goal remains open. The report is local at `/tmp/cipherrun-cov-inventory-read-error-full.json`.

System DNS resolver construction now has deterministic coverage for absent system configuration and for both system and fallback builder errors. The full locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled and measures 57,236/58,774 lines (97.383197%), reducing the missed-line count from 1,544 to 1,538. Project-wide 100% remains open; remaining uncovered network paths are listed in the local report `/tmp/cipherrun-cov-system-resolver-errors-full.json`.

TLS socket setup and blocking-task join failures now share focused, deterministic error-context tests; the IP-literal resolver path and conclusive TLS alert outcome also have coverage. The focused tests and full locked workspace/all-features/all-targets LLVM run pass with PostgreSQL enabled: 57,250/58,772 lines (97.410331%), with 1,522 missed. Project-wide 100% remains open. The report is local at `/tmp/cipherrun-cov-network-stream-errors-full.json`.

Session-resumption blocking-task join errors now preserve and test their operation context for both session establishment and resumption. The focused test and full locked workspace/all-features/all-targets LLVM run pass with PostgreSQL enabled; the main crate reports 5,073 passed, 11 ignored, and 0 failed. Workspace coverage is 57,253/58,773 lines (97.413778%), with 1,520 missed. Project-wide 100% remains open. The report is local at `/tmp/cipherrun-cov-session-task-errors-full.json`.

SQLite migration rollback now has a deterministic failure-path test for the special `revocation_json` rollback when its source table is missing; the test verifies the migration record remains intact. The focused test and full locked workspace/all-features/all-targets LLVM run pass with PostgreSQL enabled. Workspace coverage is 57,260/58,773 lines (97.425689%), with 1,513 missed; `src/db/migrations.rs` measures 230/260 lines. Project-wide 100% remains open. The report is local at `/tmp/cipherrun-cov-sqlite-revert-error-full.json`.

Advanced certificate probes now have an instrumented in-crate loopback TLS test outside the test module excluded from LLVM coverage. It exercises delegated-credential inspection, certificate compression, cipher selection and ordering, SNI certificate discovery, and DNS/IP SAN formatting. The focused test and full locked workspace/all-features/all-targets LLVM run pass with PostgreSQL enabled. Workspace coverage is 57,262/58,773 lines (97.429092%), with 1,511 missed; `src/certificates/advanced.rs` measures 704/740 lines. Project-wide 100% remains open. The report is local at `/tmp/cipherrun-cov-advanced-coverage-module-full.json`.

Vulnerability scanner severity mapping now uses one tested helper for confirmed severities and the informational fallback. The focused mapping test and full locked workspace/all-features/all-targets LLVM run pass with PostgreSQL enabled (5,076 main-crate tests, 11 ignored, plus enabled workspace targets): 57,270/58,769 lines (97.449335%), with 1,499 missed. The report is local at `/tmp/cipherrun-cov-after-vulnerability-severity.json`; project-wide 100% remains open.

Vulnerability scanner output decisions for POODLE details, BEAST cipher evidence, ROBOT/Lucky13 severity, and GREASE diagnostics now have focused pure-function tests. The checks test module passes 44 tests, and the full locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,081 main-crate tests, 11 ignored, plus enabled workspace targets): 57,312/58,794 lines (97.479335%), with 1,482 missed. The report is local at `/tmp/cipherrun-cov-after-vulnerability-outcomes.json`; project-wide 100% remains open.

Session resumption now maps expiration, blocking-task failures, handshake errors, absent sessions, resume outcomes, and conditional performance measurement through focused helpers with outcome tests. The focused session-resumption suite passes 25 tests; the full locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,087 main-crate tests, 11 ignored, plus enabled workspace targets): 57,388/58,839 lines (97.533949%), with 1,451 missed. The report is local at `/tmp/cipherrun-cov-after-session-future.json`; project-wide 100% remains open.

Advanced certificate probes now share tested mappings for blocking-task outcomes, certificate-free compression results, missing negotiated ciphers, and IPv4/IPv6 or malformed IP SAN formatting. The focused coverage test and full locked workspace/all-features/all-targets LLVM run pass with PostgreSQL enabled (5,088 main-crate tests, 11 ignored, plus enabled workspace targets): 57,420/58,846 lines (97.576726%), with 1,426 missed; `src/certificates/advanced.rs` measures 736/747 lines. The report is local at `/tmp/cipherrun-cov-after-advanced-outcomes.json`; project-wide 100% remains open.

HTTP header analysis now covers cookie preservation, duplicate-header merging, redirects with absent or invalid locations, request headers, proxy and connection failures, grade summaries, and unresolved hostnames. `src/http/tester.rs` measures 184/184 lines (100%). The full locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,096 main-crate tests, 11 ignored, plus enabled workspace targets): 57,455/58,846 lines (97.636203%), with 1,391 missed. The report is local at `/tmp/cipherrun-cov-after-http-errors.json`; project-wide 100% remains open.

Database top-domain count decoding now has tested backend-specific diagnostics for success and decode failure, and pool-event duration conversion is tested at the `u64` saturation boundary. The focused database-connection suite passes 28 tests; the full locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,098 main-crate tests, 11 ignored, plus enabled workspace targets): 57,471/58,835 lines (97.681652%), with 1,364 missed. The report is local at `/tmp/cipherrun-cov-after-db-counts.json`; `src/db/connection.rs` measures 540/548 lines. Project-wide 100% remains open.

Scanner orchestration tests now cover machine-output reporter selection, initialization failure outcomes, multi-IP routing through the public phase runner, unresolved-address probes, and recoverable preflight connection failure. The focused scanner-service suite passes 32 tests; the full locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled: 57,486/58,835 lines (97.707147%), with 1,349 missed; `src/scanner/service.rs` measures 372/390 lines. Project-wide 100% remains open. The report is local at `/tmp/cipherrun-cov-after-scanner-tests.json`.

Vulnerability SSL probe outcome tests now directly verify that inconclusive transport results remain distinct from definitive failures. The focused classification test and full locked workspace/all-features/all-targets LLVM run pass with PostgreSQL enabled (5,103 main-crate tests, 11 ignored, plus enabled workspace targets): 57,488/58,835 lines (97.710546%), with 1,347 missed; `src/utils/network.rs` measures 552/563 lines. Project-wide 100% remains open. The report is local at `/tmp/cipherrun-cov-after-network-classifier.json`.

The protocol feature detector now models TLS record reads as `Option`: truncated records and socket read errors already map to “no record,” so its prior `Result` error-propagation branches could never occur. A loopback test verifies that a ClientHello construction error still propagates through the all-IP caller. The focused feature-detection suite passes 28 tests; the full locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,104 main-crate tests, 11 ignored, plus enabled workspace targets). Line coverage remains 57,485/58,832 (97.710430%, 1,347 missed); region misses fall from 3,997 to 3,993, and `src/protocols/tester/feature_detection.rs` has 6 missed regions instead of 8. Project-wide 100% remains open. The report is local at `/tmp/cipherrun-cov-after-read-record-contract.json`.

Alert-channel health checks now have an offline system-resolver test using `localhost`, and their successful and failed structured events use compact macro invocations so LLVM attributes the executed call line correctly. The post-parse obfuscated-IP check was redundant with the raw-authority check that runs before URL normalization; existing obfuscated-address tests continue to verify rejection. The focused alert tests pass, and the full locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,105 main-crate tests, 11 ignored, plus enabled workspace targets): 57,488/58,816 lines (97.742111%), with 1,328 missed. `src/monitor/alerts/mod.rs` improves from 375/408 to 378/392 lines. Project-wide 100% remains open. The report is local at `/tmp/cipherrun-cov-after-alert-monitoring.json`.

Webhook validation now tests abbreviated, decimal, hexadecimal, and mixed obfuscated IPv4 forms before DNS resolution, plus bracketed IPv6 loopback rejection. The unreachable missing-host error branch was removed because successfully parsed HTTP(S) URLs always have a host. Focused alert tests and the full locked workspace/all-features/all-targets LLVM run pass with PostgreSQL enabled (5,106 main-crate tests, 11 ignored, plus enabled workspace targets): 57,487/58,814 lines (97.743734%), with 1,327 missed. `src/monitor/alerts/mod.rs` now measures 377/390 lines. Project-wide 100% remains open. The report is local at `/tmp/cipherrun-cov-alerts-followup.json`.

The global WebSocket send-failure event already had a structured-event assertion; its logging macro is now a single source line so LLVM attributes the executed call site. The focused WebSocket suite passes (17 tests), and the full locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,106 main-crate tests, 11 ignored, plus enabled workspace targets): 57,488/58,812 lines (97.748759%), with 1,324 missed. Project-wide 100% remains open. The report is local at `/tmp/cipherrun-cov-ws-global-event.json`.

Monitoring scan-cycle failures now go through a small logging boundary whose structured event is directly tested for severity, event name, outcome, and secret minimization. The focused test passes, and the full locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,107 main-crate tests, 11 ignored, plus enabled workspace targets): 57,490/58,810 lines (97.755484%), with 1,320 missed. Project-wide 100% remains open. The report is local at `/tmp/cipherrun-cov-monitor-cycle-failure.json`.

Monitoring domain-scan errors and task join failures now use dedicated event helpers tested for structured context, cancellation/panic codes, and private-detail redaction. Since `JoinError` represents cancellation or panic, the unreachable fallback classification was removed. Focused tests pass, and the full locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,108 main-crate tests, 11 ignored, plus enabled workspace targets): 57,499/58,805 lines (97.779100%), with 1,306 missed. Project-wide 100% remains open. The report is local at `/tmp/cipherrun-cov-monitor-domain-task-failures.json`.

The monitor's scan-cycle method now has a direct test for the empty-inventory path, which correctly completes without creating scan tasks. The focused case and full locked workspace/all-features/all-targets LLVM run pass with PostgreSQL enabled (5,109 main-crate tests, 11 ignored, plus enabled workspace targets): 57,500/58,805 lines (97.780801%), with 1,305 missed. Project-wide 100% remains open. The report is local at `/tmp/cipherrun-cov-monitor-empty-cycle.json`.

SQLite migration tests now cover malformed migration tracking schemas, unreadable down-migration paths, and failures removing migration records. The focused migration suite passes (8 tests), and the full locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,118 main-crate tests, 11 ignored, plus enabled workspace targets): 57,676/58,944 lines (97.848806%), with 1,268 missed. `src/db/migrations.rs` measures 248/260 lines; project-wide 100% remains open. The report is local at `/tmp/cipherrun-cov-migrations-errors.json`.

POODLE network-probe tests now cover out-of-bounds read lengths, truncated non-alert framing, targets without resolved socket addresses, and peers that complete the handshake but close without an alert. The focused suite passes (13 tests), and the full locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,122 main-crate tests, 11 ignored, plus enabled workspace targets): 57,684/58,944 lines (97.862378%), with 1,260 missed. `src/vulnerabilities/poodle/network_probes.rs` measures 149/172 lines; project-wide 100% remains open. The report is local at `/tmp/cipherrun-cov-poodle-framing.json`.

ALPN tests now cover failed STARTTLS connections, invalid SNI after a successful TCP connection, and comprehensive reports when SPDY probes remain inconclusive. The focused suite passes (21 tests), and the full locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,125 main-crate tests, 11 ignored, plus enabled workspace targets): 57,695/58,944 lines (97.881040%), with 1,249 missed. `src/protocols/alpn.rs` measures 248/267 lines; project-wide 100% remains open. The report is local at `/tmp/cipherrun-cov-alpn-recovery.json`.

LOGJAM's finite-field key and handshake-error decisions now use small production classifiers with tests for weak, strong, non-DH, absent-key, too-small-key, and unrelated handshake-error outcomes. The focused LOGJAM suite passes (11 tests), and the full locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,127 main-crate tests, 11 ignored, plus enabled workspace targets): 57,710/58,957 lines (97.884899%), with 1,247 missed. `src/vulnerabilities/logjam.rs` measures 204/230 lines; project-wide 100% remains open. The report is local at `/tmp/cipherrun-cov-logjam-key-results.json`.

LOGJAM probe aggregation is now exercised for supported, rejected, inconclusive, weak, and strong outcomes through the production result-collection helpers. The focused LOGJAM suite passes (12 tests), and the full locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,128 main-crate tests, 11 ignored, plus enabled workspace targets): 57,748/58,990 lines (97.894558%), with 1,242 missed. `src/vulnerabilities/logjam.rs` measures 242/263 lines; project-wide 100% remains open. The report is local at `/tmp/cipherrun-cov-logjam-aggregation.json`.

Logging coverage attribution now keeps the safe text formatter and sanitizer methods out of caller inlining in coverage builds, and excludes the logging fallback test fixtures from application-line totals. The focused logging suite passes (38 passed, 2 ignored), and the full locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,128 main-crate tests, 11 ignored, plus enabled workspace targets): 57,706/58,938 lines (97.909668%), with 1,232 missed. `src/logging.rs` measures 396/415 lines; project-wide 100% remains open. The report is local at `/tmp/cipherrun-cov-logging-coverage-attribution.json`.

The text-log sanitizer now has explicit failure-propagation tests for escaped record separators, untrusted prefixes, escaped control characters, and flushing a pending terminator. The focused case passes, and the full locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,129 main-crate tests, 11 ignored, plus enabled workspace targets): 57,705/58,938 lines (97.907971%), with 1,233 missed. The run records hits in all four sanitizer write-error paths; the global total is effectively unchanged from the prior run. Project-wide 100% remains open. The report is local at `/tmp/cipherrun-cov-logging-sanitizer-errors.json`.

An empty TLS response is now classified as premature EOF instead of a read timeout, and a loopback test verifies the `UnexpectedEof` error. The focused case and full locked workspace/all-features/all-targets LLVM run pass with PostgreSQL enabled (5,130 main-crate tests, 11 ignored, plus enabled workspace targets): 57,711/58,941 lines (97.913167%), with 1,230 missed. `src/protocols/intolerance/network.rs` improves from 124/152 to 130/155 lines; project-wide 100% remains open. The report is local at `/tmp/cipherrun-cov-empty-peer-eof.json`.

CCS loopback coverage now exercises malformed trailing alert bytes, unknown handshake and record types, and closure after a normal handshake continuation. The trailing-byte test exposed and fixed alert validation that had accepted extra bytes in the same response buffer. The focused CCS suite passes (21 tests), and the full locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,134 main-crate tests, 11 ignored, plus enabled workspace targets): 57,717/58,941 lines (97.923347%), with 1,224 missed. `src/vulnerabilities/ccs/record_analysis.rs` measures 17/17 lines; project-wide 100% remains open. The report is local at `/tmp/cipherrun-cov-ccs-inconclusive-paths.json`.

CCS now has a loopback test for a peer that completes `ServerHello` and then remains silent after receiving the premature CCS; the probe reports the expected inconclusive timeout. The unreachable zero-byte success arm was removed because `read_complete_tls_record` always returns a complete record of at least five bytes or an error. The focused CCS suite passes (22 tests), and the full locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,135 main-crate tests, 11 ignored, plus enabled workspace targets): 57,718/58,940 lines (97.926705%), with 1,222 missed. `src/vulnerabilities/ccs.rs` measures 144/164 lines; project-wide 100% remains open. The report is local at `/tmp/cipherrun-cov-ccs-post-ccs-timeout.json`.

Custom DNS resolver tests now cover unanswered A/AAAA and MX queries timing out at the configured deadline, and malformed bracketed IPv6 resolver input. The focused resolver suite passes (30 tests), and the full locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,137 main-crate tests, 11 ignored, plus enabled workspace targets): 57,730/58,940 lines (97.947065%), with 1,210 missed. `src/utils/custom_resolvers.rs` improves from 166/193 to 177/193 lines; project-wide 100% remains open. The report is local at `/tmp/cipherrun-cov-custom-resolver-errors.json`.

ClientHello tests now build key-share extensions for X25519, P-256, and an unrecognized group, and verify a minimal hello with DEFLATE disabled. The focused suite passes (12 tests), and the full locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,139 main-crate tests, 11 ignored, plus enabled workspace targets): 57,737/58,940 lines (97.958941%), with 1,203 missed. `src/protocols/handshake/client_hello.rs` improves from 175/202 to 183/202 lines; project-wide 100% remains open. The report is local at `/tmp/cipherrun-cov-client-hello-keyshares.json`.

BEAST now tests both TLS 1.0 and SSL 3.0 probes against a refused loopback connection and confirms both remain inconclusive without reporting support. The focused test and full locked workspace/all-features/all-targets LLVM run pass with PostgreSQL enabled (5,140 main-crate tests, 11 ignored, plus enabled workspace targets): 57,739/58,940 lines (97.962335%), with 1,201 missed. `src/vulnerabilities/beast.rs` improves from 129/156 to 131/156 lines; project-wide 100% remains open. The report is local at `/tmp/cipherrun-cov-beast-connect-failure.json`.

Opossum now tests TLS peers that close during negotiation and confirms that a control handshake reporting a TLS error still counts as reachable. Zero-duration local parser timeouts exercise both the vulnerable classification when the control handshake succeeds and the inconclusive classification when the control endpoint is unreachable. The focused suite passes (11 tests), and the full locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,141 main-crate tests, 11 ignored, plus enabled workspace targets): 57,755/58,940 lines (97.989481%), with 1,185 missed. `src/vulnerabilities/opossum.rs` covers 140/151 lines; project-wide 100% remains open. The report is local at `/tmp/cipherrun-cov-opossum-peer-close-postgres.json`.

Multi-IP aggregation now marks backend coverage incomplete whenever a scan fails, including when that backend returned partial vulnerability findings. New tests cover empty probes, failed preflight with later connection evidence, and partial findings merged across backends. The focused suite passes (4 tests), and the full locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,145 main-crate tests, 11 ignored, plus enabled workspace targets): 57,775/58,939 lines (98.025077%), with 1,164 missed. `src/scanner/orchestration/aggregation.rs` covers 181/187 lines; project-wide 100% remains open. The report is local at `/tmp/cipherrun-cov-aggregation-postgres.json`.

Anycast's loopback integration fixture now explicitly permits private IPs and limits execution to protocol probes, reaching the real `Scanner::run()` path without external network access. The focused Anycast test and full locked workspace/all-features/all-targets LLVM run pass with PostgreSQL enabled (5,145 main-crate tests, 11 ignored, plus enabled workspace targets): 57,776/58,939 lines (98.026773%), with 1,163 missed. `src/utils/anycast/mod.rs` covers 165/191 lines; project-wide 100% remains open. The report is local at `/tmp/cipherrun-cov-anycast-loopback-postgres.json`.

Anycast now resolves addresses through an injectable resolver helper, with the existing local UDP DNS fixture shared by unit and integration tests. Tests cover A and AAAA answers, IPv4-only and IPv6-only configuration, and NXDOMAIN handling. The focused Anycast suite (43 tests) and existing resolver tests (2 tests) pass; the full locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,149 main-crate tests, 11 ignored, plus enabled workspace targets): 57,785/58,943 lines (98.035390%), with 1,158 missed. `src/utils/anycast/mod.rs` covers 174/195 lines; project-wide 100% remains open. The report is local at `/tmp/cipherrun-cov-anycast-dns-postgres.json`.

Early Data tests now cover a stalled TLS handshake timeout using a local peer and the TLS 1.3 no-session-ticket result. The timeout fixture waits for the ClientHello and uses the real five-second handshake timeout, avoiding scheduler-dependent hangs from a paused Tokio clock. Duplicate hostname and address validation after earlier successful probes was removed from replay testing because those immutable values had already been validated. The focused suite passes (25 passed, 1 ignored); the full locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,151 main-crate tests, 11 ignored, plus enabled workspace targets): 57,785/58,927 lines (98.062009%), with 1,142 missed. `src/vulnerabilities/early_data.rs` covers 275/286 lines (96.15%). Project-wide 100% remains open; the report is local at `/tmp/cipherrun-cov-early-data.json`.

Client simulation now tests missing resolved addresses, invalid DNS names after TCP connection, TLS handshake timeouts, and RSA certificates signed with SHA-1. The focused simulator suite passes (31 tests), and the full locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,155 main-crate tests, 11 ignored, plus enabled workspace targets): 57,786/58,927 lines (98.063706%), with 1,141 missed. `src/client_sim/simulator.rs` covers 280/306 lines (91.50%). Project-wide 100% remains open; the report is local at `/tmp/cipherrun-cov-client-sim-postgres.json`.

Cipher orchestration now verifies the public protocol-test path against a refused loopback endpoint and checks that connection pooling is disabled when the target has no resolved addresses. Both focused tests pass. The full locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,157 main-crate tests, 11 ignored, plus enabled workspace targets): 57,789/58,927 lines (98.068797%), with 1,138 missed. `src/ciphers/tester/orchestration.rs` covers 261/286 lines (91.26%). Project-wide 100% remains open; the report is local at `/tmp/cipherrun-cov-cipher-orchestration-postgres.json`.

ROBOT now runs its complete two-round, five-vector oracle probe against a loopback peer that returns a consistent TLS alert, verifying that valid response samples produce a classified result instead of an inconclusive outcome. The focused ROBOT suite passes (18 tests), and the full locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,158 main-crate tests, 11 ignored, plus enabled workspace targets): 57,799/58,927 lines (98.085767%), with 1,128 missed. `src/vulnerabilities/robot.rs` covers 138/154 lines (89.61%). Project-wide 100% remains open; the report is local at `/tmp/cipherrun-cov-robot-postgres.json`.

BREACH's blocking TLS response reader now has local OpenSSL tests for a timeout before the first byte and a timeout after partial response data; the existing response bytes are retained when the later read times out. The focused BREACH suite passes (16 tests). A serialized full locked workspace/all-features/all-targets LLVM run with PostgreSQL passes (5,160 main-crate tests, 11 ignored, plus enabled workspace targets): 57,806/58,927 lines (98.097646%), with 1,121 missed. `src/vulnerabilities/breach.rs` covers 177/196 lines (90.31%). Project-wide 100% remains open; the report is local at `/tmp/cipherrun-cov-breach-stable-serial-postgres.json`.

BEAST probing now configures OpenSSL with a legacy cipher security level for its TLS 1.0 and SSL 3.0 CBC checks, allowing current OpenSSL defaults to reach legacy servers instead of reporting a false inconclusive result. A local TLS 1.0/CBC handshake test passes. The full locked workspace/all-features/all-targets LLVM coverage run, serialized with PostgreSQL enabled, passes (5,176 main-crate tests, 11 ignored, plus enabled workspace targets): 57,911/58,956 lines (98.227492%), with 1,045 missed. `src/vulnerabilities/beast.rs` covers 132/156 lines. Project-wide 100% remains open; the report is local at `/tmp/cipherrun-cov-beast-serial.json`.

The protocol-intolerance TLS alert reader now has local-peer coverage for both non-alert handshake records and warning-level alerts, confirming these recoverable responses produce no fatal alert classification. The focused case, formatting check, and full serialized locked workspace/all-features/all-targets LLVM coverage run pass with PostgreSQL enabled (5,177 main-crate tests, 11 ignored, plus enabled workspace targets): 57,913/58,956 lines (98.230884%), with 1,043 missed. `src/protocols/intolerance/network.rs` covers 132/155 lines. Project-wide 100% remains open; the report is local at `/tmp/cipherrun-cov-intolerance-nonfatal.json`.

Scan export coverage now verifies that requesting raw hello export without captured fingerprint data is a no-op, and that `--outprefix` works on a relative filename. Coverage builds keep the export methods out of caller inlining so their outcomes are attributable to the tested path. The focused scan-exporter suite passes (22 tests), and the full serialized locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,177 main-crate tests, 11 ignored, plus enabled workspace targets): 57,915/58,956 lines (98.234276%), with 1,041 missed. `src/commands/scan_exporter.rs` covers 304/326 lines. Project-wide 100% remains open; the report is local at `/tmp/cipherrun-cov-scan-exporter.json`.

Ticketbleed now has loopback TCP tests for a server that omits session tickets, clean and leaking resumed session IDs, malformed ticket responses, and an empty initial response. The focused Ticketbleed suite passes (24 tests). The full serialized workspace coverage attempt did not produce a valid report: 5,179 main-crate tests passed, while two unrelated PostgreSQL tests failed with `PoolTimedOut` after the local PostgreSQL fixture stopped responding. The last verified project-wide baseline remains 57,915/58,956 lines (98.234276%) from `/tmp/cipherrun-cov-scan-exporter.json`; project-wide 100% remains open.

Ticketbleed now also exercises aggregation across a healthy loopback IP and a closed second IP. The probe removed defensive slice-error branches that could not occur because each reader returns only the number of bytes written into its supplied buffer. The focused Ticketbleed suite passes (25 tests), and `cargo fmt --check` passes. PostgreSQL at `127.0.0.1:55432` is currently unresponsive, so this revision has no verified full-workspace coverage report; the latest valid global measurement remains from the preceding scan-exporter revision. Project-wide 100% remains open.

Certificate policy tests now cover accepted key-size and expiry thresholds, absent optional key-size data, good and unavailable revocation results, and combined signature-algorithm aliases. The focused certificate-policy suite passes (14 tests), and `cargo fmt --check` passes. The PostgreSQL fixture is still unavailable, so no new full-workspace coverage percentage is claimed; the latest verified global result remains 57,915/58,956 lines (98.234276%) from `/tmp/cipherrun-cov-scan-exporter.json`.

Webhook SSRF validation now also has a deterministic successful hostname-resolution test, asserting the lookup target, accepted public address, and returned host. All 24 focused webhook tests pass. The subsequent full workspace run at this commit is recorded below.

At commit `1c46ccb8`, the full serialized workspace/all-features/all-targets LLVM run passed using a temporary local PostgreSQL 17.12 cluster (5,186 main-crate tests passed, 11 ignored, plus all enabled workspace targets). The report measures 57,941/58,944 lines (98.298385%), with 1,003 uncovered lines. The report and per-file gap list are local at `/tmp/cipherrun-cov-current-main.json` and `/tmp/cipherrun-cov-current-main-missing.txt`; 100% coverage remains open.

API metrics middleware now verifies owner-scoped request and response counters when the authenticated principal has no tenant. The focused all-features suite passes (11 tests) and measures `src/api/middleware/metrics.rs` at 86/86 lines and 79/79 regions (100%). The full-workspace result after this test addition is recorded below.

The subsequent full serialized workspace/all-features/all-targets run passes at commit `032e4021` (5,187 main-crate tests passed, 11 ignored, plus all enabled workspace targets). Its global result is unchanged at 57,941/58,944 lines (98.298385%; 1,003 uncovered). The global report still attributes 82/86 lines to `src/api/middleware/metrics.rs`, despite the isolated all-features report showing 86/86; the focused result is not used to claim whole-workspace coverage. Reports are local at `/tmp/cipherrun-cov-032e4021.json` and `/tmp/cipherrun-cov-metrics-all-features.json`.

CLI subprocess coverage now includes a successful loopback SMTP STARTTLS negotiation and default OpenSSL discovery through `PATH`; both assert the expected user output and structured completion event. The focused `main_cli` suite passes all 20 tests. The two completion events in `src/main.rs` use compact tracing invocations so coverage is attributed to the actual event call site. This focused run does not replace the global baseline above; 100% workspace coverage remains open.

At commit `743af2b2`, the full serialized workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,187 main-crate tests passed, 11 ignored, plus all enabled workspace targets). The updated global result is 57,943/58,935 lines (98.316790%; 992 uncovered). The run includes the new CLI subprocess cases above; project-wide 100% coverage remains open. The report is local at `/tmp/cipherrun-cov-743af2b2.json`.

BEAST SSL 3.0 probing now has a loopback test for a peer that closes before handshake and a pure classification test for local protocol limits, version rejection, and transport failures. The focused BEAST suite passes all 15 tests, and `cargo fmt --check` passes. The latest global report remains the `743af2b2` result above until the next complete workspace run.

At commit `38b55178`, the full serialized workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,189 main-crate tests passed, 11 ignored, plus all enabled workspace targets). The result is 57,952/58,930 lines (98.340404%; 978 uncovered). `src/vulnerabilities/beast.rs` now measures 141/151 lines after exercising and classifying the SSL 3.0 peer-failure path. The report is local at `/tmp/cipherrun-cov-38b55178.json`; project-wide 100% remains open.

Raw ClientHello and ServerHello export now has a successful-path test that writes and verifies both artifacts with non-quiet output enabled. The focused scan-exporter suite passes (23 tests), and the serialized full workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,190 main-crate tests passed, 11 ignored, plus all enabled workspace targets). The global measurement remains 57,952/58,930 lines (98.340404%; 978 uncovered); this case verifies the paired-export behavior but does not remove a line-level gap in LLVM's report. The report is local at `/tmp/cipherrun-cov-export-hello-both.json`; project-wide 100% remains open.

OpenSSL vulnerability-handshake classification now tests `WANT_WRITE` through a pure error-code classifier, retaining the inconclusive result for this transient condition. The focused network tests pass (6 tests), and the serialized full workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,191 main-crate tests passed, 11 ignored, plus all enabled workspace targets). `src/utils/network.rs` measures 556/565 lines; workspace coverage improves to 57,955/58,932 (98.342157%; 977 uncovered). The report is local at `/tmp/cipherrun-cov-want-write.json`; project-wide 100% remains open.

Global and per-scan WebSocket progress send loops are now testable over generic sinks; tests close each broadcast channel and verify both sender loops stop cleanly. The focused WebSocket suite passes (18 tests), and the serialized full workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,192 main-crate tests passed, 11 ignored, plus all enabled workspace targets). `src/api/ws/progress.rs` measures 230/235 lines with two remaining uncovered source lines; the workspace measures 57,975/58,952 (98.342720%; 977 uncovered). The report is local at `/tmp/cipherrun-cov-ws-closed-clean.json`; project-wide 100% remains open.

The WebSocket close-handshake timeout now uses a shared helper with a direct test for a panicking receive task, verifying that the `JoinError` is logged with its scan context. The focused WebSocket suite passes (18 tests), and the serialized full workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,192 main-crate tests passed, 11 ignored, plus all enabled workspace targets). `src/api/ws/progress.rs` measures 235/239 lines; workspace coverage improves to 57,980/58,956 (98.344528%; 976 uncovered). The report is local at `/tmp/cipherrun-cov-ws-recv-error.json`; project-wide 100% remains open.

POODLE response parsing now detects truncated alerts even after earlier TLS records, and its response reader accepts an `AsyncRead` boundary so timeout and recoverable/error paths can be tested without network timing. The focused POODLE suite passes (19 tests), `cargo fmt --check` passes, and the full serialized workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,198 main-crate tests passed, 11 ignored, plus all enabled workspace targets). `src/vulnerabilities/poodle/network_probes.rs` measures 169/172 lines; workspace coverage improves to 58,000/58,956 (98.378452%; 956 uncovered). The report is local at `/tmp/cipherrun-cov-poodle-coverage.json`; project-wide 100% remains open.

TLS renegotiation now has a two-connection loopback test that returns valid ServerHello records containing the RFC 5746 extension and verifies the complete detector result. The focused renegotiation suite passes (24 tests), `cargo fmt --check` passes, and the full serialized workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,199 main-crate tests passed, 11 ignored, plus all enabled workspace targets). `src/protocols/renegotiation.rs` measures 155/167 lines; workspace coverage improves to 58,011/58,956 (98.397110%; 945 uncovered). The report is local at `/tmp/cipherrun-cov-renegotiation-success.json`; project-wide 100% remains open.

TLS intolerance network probes now explicitly cover targets without resolved socket addresses, and alert parsing reads its record length directly after the existing minimum-size validation guarantees those bytes are present. The focused network suite passes (14 tests), `cargo fmt --check` passes, and the full serialized workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,200 main-crate tests passed, 11 ignored, plus all enabled workspace targets). `src/protocols/intolerance/network.rs` measures 128/148 lines; workspace coverage improves to 58,007/58,949 (98.402009%; 942 uncovered). The report is local at `/tmp/cipherrun-cov-intolerance-gaps.json`; project-wide 100% remains open.

Raw hello export now verifies both visible output and the quiet-mode path; artifact export diagnostics also verify that filesystem write errors are classified while output paths and content remain redacted. The focused scan-exporter suite passes (24 tests), and the serialized locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,201 main-crate tests, 11 ignored, plus enabled workspace targets): 58,011/58,931 lines (98.438852%; 920 uncovered). `src/commands/scan_exporter.rs` measures 308/308 lines. Project-wide 100% remains open; the report is local at `/tmp/cipherrun-cov-scan-export-quiet.json`.

TLS_FALLBACK_SCSV outcome selection now has explicit coverage for protected, vulnerable, inconclusive, not-applicable, and unsupported results; the structured protocol-detection and completion events are kept attributable to their tested callsites. The focused SCSV suite passes (59 tests), and the serialized locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,202 main-crate tests, 11 ignored, plus enabled workspace targets): 58,021/58,920 lines (98.474202%; 899 uncovered). `src/protocols/fallback_scsv.rs` measures 90/90 lines. Project-wide 100% remains open; the report is local at `/tmp/cipherrun-cov-fallback-scsv.json`.

CT streaming coverage now exercises injected graceful shutdown, non-silent stats reporting, safe task-join error reporting, the default resolver's loopback rejection, and JSON serialization failures with secret redaction. The focused streamer suite passes (40 tests), and the serialized locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,206 main-crate tests, 11 ignored, plus enabled workspace targets): 58,065/58,944 lines (98.508754%; 879 uncovered). `src/ct_logs/streamer.rs` measures 331/334 LLVM lines, with no executable source lines listed as uncovered. Project-wide 100% remains open; the report is local at `/tmp/cipherrun-cov-ct-streamer-clean.json`.

ServerHello capture now tests record-header and payload timeouts against loopback peers, invalid synchronous socket timeouts, ClientHello write failures, and the shared asynchronous timeout/error mapping. The focused capture suite passes (20 tests), and the serialized locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,212 main-crate tests, 11 ignored, plus enabled workspace targets): 58,103/58,962 lines (98.543129%; 859 uncovered). `src/fingerprint/capture_server.rs` measures 281/281 lines. Project-wide 100% remains open; the report is local at `/tmp/cipherrun-cov-capture-final.json`.

OpenSSL client coverage now includes CA-file versus CA-directory arguments, private IP literal rejection, negotiated session cipher precedence, missing-pipe and reader-panic handling, child wait errors, timeout/kill races, and safe subprocess completion logs. Its focused suite passes (23 tests); the serialized locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,216 main-crate tests, 11 ignored, plus enabled workspace targets): 58,142/58,986 lines (98.569152%; 844 uncovered). `src/external/openssl_client.rs` measures 378/385 lines. Project-wide 100% remains open; the report is local at `/tmp/cipherrun-cov-openssl-full-final.json`.

SSL 3 cipher probing now isolates the optional minimum-version configuration outcome so the disabled, accepted, and backend-rejected cases are directly tested. The focused network suite passes (100 tests), and the serialized locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,217 main-crate tests, 11 ignored, plus enabled workspace targets): 58,151/58,995 lines (98.569370%; 844 uncovered). This testability refactor did not reduce the absolute uncovered-line count; project-wide 100% remains open. The report is local at `/tmp/cipherrun-cov-network-ssl3.json`.

Scan WebSocket setup now runs through a generic connection handler, with a failing sink test proving that an initial-message write failure logs its scan context and stops before spawning stream tasks. The focused test passes, and the serialized locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,218 main-crate tests, 11 ignored, plus enabled workspace targets): 58,169/59,013 lines (98.569807%; 844 uncovered). The targeted previously untested early-return path is now covered, though the global uncovered-line count is unchanged; `src/api/ws/progress.rs` measures 253/257 lines. Project-wide 100% remains open; the report is local at `/tmp/cipherrun-cov-ws-initial-send.json`.

CLI Rustls-provider initialization now uses a small injectable mapper, with tests for both successful installation and the already-installed/error case. The serialized locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,218 main-crate tests, 11 ignored, plus enabled workspace targets): 58,179/59,017 lines (98.580070%; 838 uncovered). `src/main.rs` measures 39/39 lines; six uncovered lines were closed globally. Project-wide 100% remains open; the report is local at `/tmp/cipherrun-cov-main-provider.json`.

SSL 3 cipher probes now short-circuit through a tested helper when local protocol setup fails, so the inconclusive outcome is returned without attempting the network probe. The focused network suite passes (101 tests), and the serialized locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,219 main-crate tests, 11 ignored, plus enabled workspace targets): 58,190/59,028 lines (98.580335%; 838 uncovered). The targeted zero-count setup path is now covered, but the project-wide uncovered-line total is unchanged; 100% remains open. The report is local at `/tmp/cipherrun-cov-network-failure-short-circuit.json`.

Multi-IP aggregation now tests fallback to the observed certificate chain when a requested leaf fingerprint has no match and avoids duplicate partial-scan detail annotations. Two unreachable fallback paths were removed after establishing their invariants. The focused aggregation suite passes (6 tests), and the serialized locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,221 main-crate tests, 11 ignored, plus enabled workspace targets): 58,195/59,028 lines (98.588805%; 833 uncovered). `src/scanner/orchestration/aggregation.rs` measures 186/187 lines. Project-wide 100% remains open; the report is local at `/tmp/cipherrun-cov-aggregation-targeted.json`.

DROWN SSLv2 record reading now has an explicit test for a truncated three-byte header followed by EOF, alongside the existing two-byte and timeout cases. The focused test passes, as does the serialized locked workspace/all-features/all-targets LLVM run with PostgreSQL enabled (5,222 main-crate tests, 11 ignored, plus enabled workspace targets). The measured total remains 58,195/59,028 lines (98.588805%; 833 uncovered), so this case adds regression coverage without reducing the current global line-miss count. Project-wide 100% remains open; the report is local at `/tmp/cipherrun-cov-drown-short-header.json`.

CCS probing now has deterministic loopback coverage for the ServerHello timeout and the total read-iteration guard against peers that drip incomplete record bytes. Impossible slice-length and integer-overflow fallbacks were removed based on the `AsyncRead` byte-count contract and TLS's `u16` record-length bound. Both focused tests and the serialized locked workspace/all-features/all-targets LLVM run pass with PostgreSQL enabled (5,224 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage improves to 58,197/59,018 lines (98.608899%; 821 uncovered); `src/vulnerabilities/ccs.rs` measures 146/154 lines. Project-wide 100% remains open; the report is local at `/tmp/cipherrun-cov-ccs-limits.json`.

CCS timeout and iteration-limit tests now capture the emitted structured diagnostics and assert their stable `event_name` plus timeout `error_code` or iteration-limit `reason`. The focused CCS test suite passes (24 tests), and the serialized locked workspace/all-features/all-targets LLVM run passes (5,224 main-crate tests, 11 ignored, plus enabled workspace targets). LLVM's line total remains 58,197/59,018 (98.608899%; 821 uncovered), because it does not attribute execution to the covered tracing macro argument lines. The report is local at `/tmp/cipherrun-cov-ccs-events.json`; project-wide 100% remains open.

API server lifecycle coverage now exercises a transient TCP accept error and its retry event, rejection of an empty mTLS trust store, and safe logging of a failed shutdown-signal result while serving and stopping the server. The focused API server suite passes (24 tests); the serialized locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,227 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage is 58,226/59,037 lines (98.626285%; 811 uncovered); `src/api/server.rs` measures 351/360 lines. Project-wide 100% remains open; the report is local at `/tmp/cipherrun-cov-api-server-retries.json`.

Signature-algorithm probing now has a regression test for an SNI hostname exceeding TLS's 16-bit vector limit, asserting the result remains inconclusive and unsupported. The focused LLVM test passes, and the serialized locked workspace/all-features/all-targets run passes with PostgreSQL enabled (5,228 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage improves to 58,228/59,037 lines (98.629673%; 809 uncovered); `src/protocols/signatures.rs` measures 176/190 lines, with the remaining misses in STARTTLS setup, handshake construction, and record parsing paths. Project-wide 100% remains open; the report is local at `/tmp/cipherrun-cov-signature-sni-full.json`.

Client-CA enumeration now tests that a refused STARTTLS/SMTP connection returns an inconclusive result without claiming client authentication. The focused test and serialized locked workspace/all-features/all-targets LLVM run pass with PostgreSQL enabled (5,229 main-crate tests, 11 ignored, plus enabled workspace targets). The measured total remains 58,228/59,037 lines (98.629673%; 809 uncovered); this transport-error case adds a regression assertion but does not reduce the uncovered-line count. The report is local at `/tmp/cipherrun-cov-client-cas-starttls.json`; project-wide 100% remains open.

Client-CA enumeration also exercises a complete SMTP STARTTLS negotiation, verifies the ClientHello is sent, and classifies a malformed TLS response as inconclusive. The focused test passes, and the serialized locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,230 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage improves to 58,231/59,037 lines (98.634754%; 806 uncovered); `src/protocols/client_cas.rs` measures 126/144 lines, with remaining misses in timeout/oversized-response and client-CA extraction paths. Project-wide 100% remains open; the report is local at `/tmp/cipherrun-cov-client-cas-starttls-success.json`.

Client-CA enumeration now also completes a successful SMTP STARTTLS exchange and extracts the server's CertificateRequest CA distinguished name. The focused test passes, and the serialized locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,231 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage improves to 58,237/59,037 lines (98.644918%; 800 uncovered); `src/protocols/client_cas.rs` measures 132/144 lines, with remaining misses in bounded read timeout/oversize guards and related exceptional paths. Project-wide 100% remains open; the report is local at `/tmp/cipherrun-cov-client-cas-extract.json`.

Client-CA tests now cover oversized SNI rejection, the bounded handshake-reader timeout, and deduplication of repeated certificate authorities. The focused client-CA suite passes (36 tests), and the serialized locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,233 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage improves to 58,240/59,037 lines (98.649999%; 797 uncovered); `src/protocols/client_cas.rs` measures 135/144 lines. LLVM still lists the duplicate-authority branch and defensive `AsyncRead` length guard among the misses; project-wide 100% remains open. The report is local at `/tmp/cipherrun-cov-client-cas-bounds.json`.

Client-CA timeout durations are now supplied through a private helper while the public production path retains its existing 10-second connection/read and 2-second per-read limits. A loopback peer test verifies the overall read timeout returns an inconclusive result. The focused test and serialized locked workspace/all-features/all-targets LLVM run pass with PostgreSQL enabled (5,234 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage is 58,253/59,048 lines (98.653638%; 795 uncovered); `src/protocols/client_cas.rs` measures 148/155 lines, with remaining misses in duplicate-authority handling and defensive length validation. Project-wide 100% remains open; the report is local at `/tmp/cipherrun-cov-client-cas-read-timeout.json`.

API job-retention cleanup now has a regression test for a dropped shutdown sender. The shutdown decision was moved out of the `tokio::select!` branch so LLVM can attribute execution to the exit path; runtime behavior is unchanged. The focused test and serialized locked workspace/all-features/all-targets LLVM run pass with PostgreSQL enabled (5,235 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage is 58,255/59,049 lines (98.655354%; 794 uncovered); `src/api/state.rs` measures 604/620 lines. Project-wide 100% remains open; the report is local at `/tmp/cipherrun-cov-state-retention-branch.json`.

Vulnerability summary formatting now iterates over its severity counts instead of repeating five formatting branches, preserving the existing labels, alignment, and optional warning text. The formatting test asserts each rendered severity and warning exactly. `cargo fmt --check` passes, and the serialized locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,235 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage improves to 58,258/59,049 lines (98.660435%; 791 uncovered); `src/vulnerabilities/tester.rs` measures 216/223 lines. Project-wide 100% remains open; the report is local at `/tmp/cipherrun-cov-vulnerability-summary.json`.

Vulnerability orchestration now tests the public `test_requested` dispatcher for both broad full and fast scans against a refused loopback target, verifying each mode returns its planned checks. The focused case passes, and the serialized locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,236 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage improves to 58,261/59,049 lines (98.665515%; 788 uncovered); `src/vulnerabilities/tester/orchestration.rs` measures 600/609 lines. The report is local at `/tmp/cipherrun-cov-vulnerability-dispatch.json`; project-wide 100% remains open.

TLS renegotiation now has a three-connection loopback test that omits RFC 5746 from both raw ServerHello responses and returns a fatal alert to the OpenSSL fallback probe. It verifies the final result stays inconclusive and requires manual verification. The focused case passes, and the serialized locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,237 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage improves to 58,265/59,049 lines (98.672289%; 784 uncovered); `src/protocols/renegotiation.rs` measures 159/167 lines. The report is local at `/tmp/cipherrun-cov-renegotiation-fallback.json`; project-wide 100% remains open.

Certificate cipher-selection now has a loopback regression test for a peer that closes during TLS negotiation; it verifies the OpenSSL handshake failure is returned with actionable context. The focused case passes, and the serialized locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,238 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage improves to 58,269/59,049 lines (98.679063%; 780 uncovered); `src/certificates/advanced.rs` measures 740/747 lines. The report is local at `/tmp/cipherrun-cov-cipher-selection-error-postgres.json`; project-wide 100% remains open.

Delegated-credential transcript parsing now has a constructed TLS 1.3 Certificate message test that verifies extension 34 is found and its RFC 9345 structure is analyzed. The focused test and serialized locked workspace/all-features/all-targets LLVM run pass with PostgreSQL enabled (5,239 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage remains 58,269/59,049 lines (98.679063%; 780 uncovered): LLVM does not attribute the executed early-return branch's closing-brace source line. The report is local at `/tmp/cipherrun-cov-delegated-credential-transcript-refactor.json`; project-wide 100% remains open.

Delegated-credential transcript dispatch is now isolated from network acquisition, and the synthetic TLS Certificate test drives the production dispatch helper, including TLS-version filtering and certificate fallback handling. The serialized locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,239 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage improves to 58,273/59,052 lines (98.680824%; 779 uncovered); `src/certificates/advanced.rs` measures 744/750 lines. The report is local at `/tmp/cipherrun-cov-delegated-credential-dispatch.json`; project-wide 100% remains open.

API request-metric pruning now tests expired hourly and daily timestamps for both global and principal-scoped statistics. The retention checks use a single predicate that preserves entries if the clock cutoff cannot be computed and removes expired entries otherwise. The focused case and serialized locked workspace/all-features/all-targets LLVM run pass with PostgreSQL enabled (5,240 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage improves to 58,275/59,052 lines (98.684211%; 777 uncovered); `src/api/state.rs` measures 606/620 lines. The report is local at `/tmp/cipherrun-cov-api-state-request-pruning-predicates.json`; project-wide 100% remains open.

API executor start and shutdown failures now pass through dedicated result handlers, tested for structured severity, stable event names, and secret-safe error context. The focused case and serialized locked workspace/all-features/all-targets LLVM run pass with PostgreSQL enabled (5,241 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage improves to 58,283/59,058 lines (98.687731%; 775 uncovered); `src/api/state.rs` measures 614/626 lines. The report is local at `/tmp/cipherrun-cov-api-executor-failure-events.json`; project-wide 100% remains open.

Client-CA aggregation now has direct regression coverage for unique and duplicate distinguished names. The TLS reader also relies on the documented `AsyncRead::read` byte-count guarantee instead of retaining an impossible out-of-buffer error path. The focused client-CA tests pass (37 tests); the serialized locked workspace/all-features/all-targets LLVM run passes with PostgreSQL enabled (5,253 main-crate tests, 11 ignored, plus enabled workspace targets): 58,291/59,062 lines (98.694592%; 771 uncovered). `src/protocols/client_cas.rs` measures 156/159 lines. The report is local at `/tmp/cipherrun-cov-client-ca-dedup.json`; project-wide 100% remains open.

API background-task cleanup now yields to detached shutdown work in its lifecycle test, exercising the fallback executor shutdown path. Structured executor failure events retain their existing severity and redaction assertions; compacting their macro invocations lets LLVM attribute the executed statements to source lines. The focused API-state suite passes (35 tests), and the serialized locked workspace/all-features/all-targets run passes with PostgreSQL enabled (5,242 main-crate tests, 11 ignored, plus enabled workspace targets): 58,295/59,055 lines (98.713064%; 760 uncovered). `src/api/state.rs` measures 618/619 lines; its only remaining missed line is the false-valued rate-limiter shutdown notification branch. The report is local at `/tmp/cipherrun-cov-api-state-watch-events.json`; project-wide 100% remains open.

The API rate-limiter cleanup test now waits for its false-valued watch notification to be processed before shutdown, covering both changed-but-not-stopping and stopping outcomes. The focused API-state suite passes (35 tests); the serialized locked workspace/all-features/all-targets run passes with PostgreSQL enabled (5,242 main-crate tests, 11 ignored, plus enabled workspace targets). `src/api/state.rs` now measures 619/619 lines (100%), and workspace coverage is 58,296/59,055 (98.714757%; 759 uncovered). The report is local at `/tmp/cipherrun-cov-api-state-false-signal.json`; project-wide 100% remains open.

Compliance framework metadata and loading now route embedded-resource fallback through directly testable helpers. Tests cover successful HIPAA metadata/framework loading and unknown embedded names; the focused source suite passes (7 tests), formatting and diff checks pass, and the serialized locked workspace/all-features/all-targets run passes with PostgreSQL enabled (5,244 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage improves to 58,324/59,071 lines (98.735420%; 747 uncovered); `src/compliance/source.rs` measures 176/184 lines. The report is local at `/tmp/cipherrun-cov-compliance-fallbacks.json`; project-wide 100% remains open.

Compliance fallback coverage now also exercises absent on-disk files through the same metadata and framework path-selection helpers used by production, plus malformed embedded rules with preserved framework context. The focused source suite passes (10 tests), formatting and diff checks pass, and the serialized locked workspace/all-features/all-targets run passes with PostgreSQL enabled (5,247 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage improves to 58,349/59,088 lines (98.749323%; 739 uncovered); `src/compliance/source.rs` measures 201/201 lines (100%). The report is local at `/tmp/cipherrun-cov-compliance-full-fallbacks.json`; project-wide 100% remains open.

Anycast scanning now routes DNS resolution outcomes through a directly testable processing step. A regression test covers successful DNS resolution returning no addresses and verifies the scan exits with the expected resolution error; the focused anycast suite passes (40 tests), and the serialized locked workspace/all-features/all-targets run passes with PostgreSQL enabled. Coverage improves to 58,363/59,099 lines (98.754632%; 736 uncovered). The report is local at `/tmp/cipherrun-cov-anycast-resolution.json`; project-wide 100% remains open.

Delegated-credential transcript parsing now tests both non-Certificate handshake messages and Certificate entries that contain only unrelated extensions. The focused regression tests and serialized locked workspace/all-features/all-targets LLVM run pass with PostgreSQL enabled (5,250 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage improves to 58,364/59,099 lines (98.756324%; 735 uncovered); `src/certificates/advanced.rs` now covers the no-delegated-credential-extension branch, with the remaining misses in the no-peer-certificate cleanup path. The report is local at `/tmp/cipherrun-cov-advanced-other-cert-extension-full.json`; project-wide 100% remains open.

OpenSSL subprocess output collection now has a directly testable timeout-wait boundary. Coverage tests verify an injected child-wait failure is propagated, a configured timeout uses the child-wait path, and a later `(NONE)` cipher does not replace the negotiated cipher. The focused tests and serialized locked workspace/all-features/all-targets LLVM run pass with PostgreSQL enabled (5,253 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage is 58,379/59,113 lines (98.758310%; 734 uncovered); `src/external/openssl_client.rs` has no uncovered lines. The report is local at `/tmp/cipherrun-cov-openssl-client-wait-error-full.json`; project-wide 100% remains open.

Peer-certificate capture now routes both present and absent certificate outcomes through a single result helper after the TLS stream and captured transcript are released. A regression test verifies the absent-certificate diagnostic; the focused tests and serialized locked workspace/all-features/all-targets LLVM run pass with PostgreSQL enabled (5,254 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage improves to 58,386/59,115 lines (98.766810%; 729 uncovered); `src/certificates/advanced.rs` has no uncovered lines. The report is local at `/tmp/cipherrun-cov-advanced-peer-certificate-full.json`; project-wide 100% remains open.

The popular-client simulation regression now lives in a coverage-instrumented test module and exercises the bundled family selection without network access. The focused case and serialized locked workspace/all-features/all-targets LLVM run pass with PostgreSQL enabled (5,254 main-crate tests, 11 ignored, plus enabled workspace targets). The measured total remains 58,386/59,115 lines (98.766810%; 729 uncovered); the remaining simulator misses are certificate-key fallback cases and an LLVM-attributed async block exit. The report is local at `/tmp/cipherrun-cov-client-sim-popular-full.json`; project-wide 100% remains open.

Cipher-test orchestration now has coverage-instrumented regressions for recovered-network logging, the no-address connection-pool fallback, and classification of successful, retryable, and other failed batch results. Their tracing calls are kept on one source line so LLVM attributes the emitted event fields to executed locations. Focused tests and the serialized locked workspace/all-features/all-targets run pass with PostgreSQL enabled (5,254 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage improves to 58,386/59,106 lines (98.781850%; 720 uncovered); remaining misses in this module are retry-round exhaustion. The report is local at `/tmp/cipherrun-cov-cipher-orchestration-events-full.json`; project-wide 100% remains open.

Cipher-test retry-loop termination now routes through a directly testable retry transition. A regression test verifies the loop stops at the configured retry-round limit while preserving the pending retry result; focused orchestration tests pass (45 tests total across the coverage and existing orchestration modules), and the serialized locked workspace/all-features/all-targets run passes with PostgreSQL enabled (5,255 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage improves to 58,402/59,113 lines (98.797219%; 711 uncovered); `src/ciphers/tester/orchestration.rs` now has no uncovered lines. The report is local at `/tmp/cipherrun-cov-cipher-retry-exhaustion-full.json`; project-wide 100% remains open.

Database pool connection telemetry now uses one structured source line, allowing LLVM to attribute the event fields exercised by the existing SQLite and PostgreSQL pool tests. The focused database-connection suite passes (28 tests), formatting and diff checks pass, and the serialized locked workspace/all-features/all-targets run passes with PostgreSQL enabled (5,255 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage improves to 58,402/59,105 lines (98.810591%; 703 uncovered); `src/db/connection.rs` now has no uncovered lines. The report is local at `/tmp/cipherrun-cov-db-connected-event-full.json`; project-wide 100% remains open.

Migration-directory entry conversion and PostgreSQL rollback now have direct tests for their error mappings. The focused migration coverage suite passes (3 tests), formatting and diff checks pass, and the serialized locked workspace/all-features/all-targets run passes with PostgreSQL enabled (5,258 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage improves to 58,420/59,111 lines (98.831013%; 691 uncovered); `src/db/migrations.rs` now has no uncovered lines. The report is local at `/tmp/cipherrun-cov-db-migration-errors-full.json`; project-wide 100% remains open.

ClientHello parsing now uses the already-validated TLS record boundary directly and removes overflow/error branches that cannot occur for 16-bit wire lengths. Supported-group parsing relies on the guaranteed two-byte chunks instead of preserving an impossible conversion error. The focused parser suite passes (22 tests), formatting passes, and the serialized locked workspace/all-features/all-targets coverage run passes with PostgreSQL configured (5,269 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage improves to 58,414/59,092 lines (98.852637%; 678 uncovered); `src/fingerprint/client_hello_capture.rs` measures 369/376 lines. The full report is local at `/tmp/cipherrun-cov-client-hello-parser.json`; project-wide 100% remains open.

ClientHello round-trip coverage now verifies cipher suites, extension parsing, and a valid SNI hostname. Cipher-suite decoding uses its guaranteed two-byte chunks, and serialization writes length fields into offsets created by the same serializer without unreachable optional-slice branches. The focused parser suite passes (23 tests), formatting passes, and the serialized locked workspace/all-features/all-targets run passes with PostgreSQL configured (5,270 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage is 58,411/59,084 lines (98.860944%; 673 uncovered); `src/fingerprint/client_hello_capture.rs` measures 366/368 lines. The report is local at `/tmp/cipherrun-cov-client-hello-roundtrip.json`; project-wide 100% remains open.

JARM probe writing is isolated behind a generic async stream helper so timeout and shutdown behavior can be tested with an in-memory duplex stream. Regression tests also exercise a successful local SMTP STARTTLS negotiation before probe transmission and the truncated extension-list error path. The focused JARM suite passes (44 tests), formatting passes, and the serialized locked workspace/all-features/all-targets run passes with PostgreSQL configured (5,273 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage improves to 58,513/59,179 lines (98.874601%; 666 uncovered); JARM no longer appears in the missing-line report. The full report is local at `/tmp/cipherrun-cov-jarm-probe-paths-final.json`; project-wide 100% remains open.

Client simulation coverage now exercises malformed RSA DER fallback, unknown EC key-size reporting, and the absent client-profile path. EC key sizing uses `x509-parser`'s infallible `ECPoint` representation for the already-validated EC algorithm OID; an unreachable parse-error fallback was removed. The focused simulator coverage tests pass (4 tests), formatting passes, and the serialized locked workspace/all-features/all-targets run passes with PostgreSQL configured (5,276 main-crate tests, 11 ignored, plus enabled workspace targets). Coverage improves to 58,527/59,187 lines (98.884890%; 660 uncovered); `src/client_sim/simulator.rs` measures 327/327 lines. The full report is local at `/tmp/cipherrun-cov-client-sim-final.json`; project-wide 100% remains open.

Logger formatting is now centralized for JSON and sanitized text output, subscriber initialization errors share a stable mapper, and drop-monitor startup degradation plus telemetry shutdown failures have direct tests. The focused logging suite passes (45 tests, 0 failures, 0 ignored); the serialized locked all-workspace/all-features/all-targets LLVM coverage run also passes with PostgreSQL configured. Coverage measures 58,536/59,183 lines (98.906780%; 647 uncovered); `src/logging.rs` measures 405/411 lines. Remaining logger lines concern telemetry shutdown reporting; the project-wide 100% goal remains open. The report is local at `/tmp/cipherrun-cov-logging-verified.json`.

Certificate policy tests now cover hostname mismatch violations and rejection of an empty prohibited-signature value. Formatting and all 16 certificate-rule tests pass. The serialized locked all-workspace/all-features/all-targets LLVM coverage run passes with PostgreSQL configured and measures 58,547/59,183 lines (98.925367%; 636 uncovered); `src/policy/rules/certificate.rs` no longer has uncovered lines. The report is local at `/tmp/cipherrun-cov-cert-rules.json`; project-wide 100% remains open.

OpenTelemetry shutdown-failure coverage now runs with a local WARN-enabled tracing subscriber, and the structured warning is kept on one source line so LLVM attributes the emitted event correctly. Formatting and the focused shutdown test pass; the serialized locked all-workspace/all-features/all-targets coverage run passes with PostgreSQL configured and measures 58,547/59,181 lines (98.928710%; 634 uncovered). `src/logging.rs` no longer has uncovered lines. The report is local at `/tmp/cipherrun-cov-otel-flush-full.json`; project-wide 100% remains open.

STARTTLS text negotiation tests now cover unexpected protocol greetings, tagged capability errors, invalid POP3 capability status, and unterminated multiline/prefix responses. Formatting and all 7 focused negotiation tests pass; the serialized locked all-workspace/all-features/all-targets coverage run passes with PostgreSQL configured and measures 58,562/59,181 lines (98.954056%; 619 uncovered). `src/starttls/text_protocol.rs` now has two uncovered lines. The report is local at `/tmp/cipherrun-cov-starttls-text-protocol.json`; project-wide 100% remains open.

POP3 dot-terminated capability tests now exercise a successful status-prefixed exchange and the missing-terminator failure path. The focused case and the serialized locked all-workspace/all-features/all-targets coverage run pass with PostgreSQL configured; coverage measures 58,563/59,181 lines (98.955746%; 618 uncovered). `src/starttls/text_protocol.rs` has one remaining structural line (line 280). The report is local at `/tmp/cipherrun-cov-starttls-dot-terminator.json`; project-wide 100% remains open.

Fallback SCSV per-IP outcome mapping now explicitly distinguishes `not_applicable`, and its tests cover every outcome, the invalid-state fallback, a downgrade response, and malformed records. Formatting, all 34 focused SCSV tests, and the serialized locked all-workspace/all-features/all-targets run pass with PostgreSQL configured. Coverage measures 58,570/59,170 lines (98.985973%; 600 uncovered); `src/protocols/fallback_scsv/network.rs` no longer has uncovered lines. The report is local at `/tmp/cipherrun-cov-fallback-scsv-final.json`; project-wide 100% remains open.

CCS timeout and total-read-limit events now use source lines that LLVM attributes to the existing WARN/DEBUG-enabled tracing tests. Formatting, all 24 focused CCS tests, and the serialized locked all-workspace/all-features/all-targets run pass with PostgreSQL configured. Coverage measures 58,570/59,162 lines (98.999358%; 592 uncovered); `src/vulnerabilities/ccs.rs` no longer has uncovered lines. The report is local at `/tmp/cipherrun-cov-ccs.json`; project-wide 100% remains open.

Anycast DNS family failures now have a loopback-only regression test that verifies IPv4 and IPv6 failures are logged at DEBUG and scanning can continue without exposing the hostname. The DNS failure event macros are kept on single source lines for accurate LLVM attribution. Formatting, the focused Anycast regression, and the serialized locked all-workspace/all-features/all-targets coverage run pass with PostgreSQL configured. Coverage measures 58,570/59,148 lines (99.022790%; 578 uncovered); `src/utils/anycast/mod.rs` has four uncovered lines. The full report is local at `/tmp/cipherrun-cov-anycast-dns-final.json`; project-wide 100% remains open.

Anycast resolver initialization error mapping and cross-family DNS record filtering are isolated into testable helpers, with tests for safe configuration errors and both A/AAAA match and ignore outcomes. The focused helper tests and serialized locked all-workspace/all-features/all-targets coverage run pass with PostgreSQL configured (5,291 main-crate unit tests). Coverage measures 58,575/59,149 lines (99.029569%; 574 uncovered); `src/utils/anycast/mod.rs` no longer has uncovered lines. The full report is local at `/tmp/cipherrun-cov-anycast-records.json`; project-wide 100% remains open.

HTTP/3 client construction now has a focused test for invalid host configuration and its actionable error mapping. The focused test and serialized locked all-workspace/all-features/all-targets coverage run pass with PostgreSQL configured (5,292 main-crate unit tests). Coverage measures 58,579/59,149 lines (99.036332%; 570 uncovered); `src/protocols/alpn.rs` still has uncovered HTTP/3 and STARTTLS outcomes. The report is local at `/tmp/cipherrun-cov-alpn-client-builder.json`; project-wide 100% remains open.

Renegotiation now has loopback coverage for successful OpenSSL TLS negotiation, connection refusal, valid and malformed ServerHello messages, and alerts. Alerts without a diagnostic ServerHello are classified as inconclusive. The unreachable early-exit check for a `Detected` result was removed because current probes return only `NotDetected` or `Inconclusive`; blocking-task error context has a direct test. Focused protocol tests and the serialized locked all-workspace/all-features/all-targets coverage run pass with PostgreSQL configured. Coverage measures 58,585/59,147 lines (99.049825%; 562 uncovered); `src/protocols/renegotiation.rs` no longer has uncovered lines. The report is local at `/tmp/cipherrun-cov-renegotiation-final4.json`; project-wide 100% remains open.

`ClientHelloCapture` now parses the optional extension block through an explicit helper, and a public-API integration test round-trips extension-free and SNI-bearing ClientHello messages with SNI after another extension. Focused tests and the serialized locked all-workspace/all-features/all-targets coverage run pass with PostgreSQL configured; the parser file has no uncovered lines. Project-wide coverage measures 58,590/59,152 lines (99.049905%; 562 uncovered), reported locally at `/tmp/cipherrun-cov-client-hello-parser-final2.json`; 100% remains open.

OpenSSL session parsing now has an explicit regression for `(NONE)` as the first session cipher, alongside a local executable fixture that exercises the public `OpenSslClient::run` path. The parser's previously uncovered session-state line is covered. Focused OpenSSL tests and the serialized locked all-workspace/all-features/all-targets coverage run pass with PostgreSQL configured. Project-wide coverage measures 58,589/59,150 lines (99.051564%; 561 uncovered), reported locally at `/tmp/cipherrun-cov-openssl-parser-edge-final.json`; 100% remains open.

STARTTLS dot-terminated capability parsing now tests the valid protocol form that omits an initial status line; a loopback peer confirms the STARTTLS capability is accepted. `src/starttls/text_protocol.rs` is fully covered. Focused STARTTLS tests and the serialized locked all-workspace/all-features/all-targets coverage run pass with PostgreSQL configured. Project-wide coverage measures 58,590/59,150 lines (99.053254%; 560 uncovered), reported locally at `/tmp/cipherrun-cov-starttls-dot-final.json`; 100% remains open.

Custom DNS resolver result handling is split into testable normalization and MX collection helpers. Tests cover empty and private IP results, MX sorting/deduplication, null MX behavior, resolver timeouts, and initialization error mapping. `src/utils/custom_resolvers.rs` is fully covered; its 35 focused unit tests and the serialized locked all-workspace/all-features/all-targets coverage run pass with PostgreSQL configured. Project-wide coverage measures 58,612/59,156 lines (99.080398%; 544 uncovered), reported locally at `/tmp/cipherrun-cov-custom-resolvers-error-map-final.json`; 100% remains open.

SMTP STARTTLS signature enumeration now exercises truncated, oversized, and invalid TLS record headers across all signature probes. The HTTP port-hint regression test now uses an ephemeral listener instead of binding port 8080, removing a parallel-test collision. The serialized locked all-workspace/all-features/all-targets coverage run passes with PostgreSQL configured. Project-wide coverage measures 58,621/59,163 lines (99.083887%; 542 uncovered), reported locally at `/tmp/cipherrun-cov-signatures-and-port-hint-final-summary.json`; 100% remains open.

HTTP detection now has a regression for a malformed status line returned after the HTTP probe request, covering its unknown-protocol outcome. The focused test and serialized locked all-workspace/all-features/all-targets run pass with PostgreSQL configured. Project-wide coverage measures 58,629/59,163 lines (99.097409%; 534 uncovered), reported locally at `/tmp/cipherrun-cov-http-invalid-status-final-summary.json`; 100% remains open.

ClientHello SNI construction now tests and rejects a hostname whose encoded name list would exceed the 16-bit TLS vector limit. The focused regression and serialized locked all-workspace/all-features/all-targets run pass with PostgreSQL configured. Project-wide coverage measures 58,630/59,163 lines (99.099099%; 533 uncovered), reported locally at `/tmp/cipherrun-cov-client-hello-sni-limit-summary.json`; 100% remains open.

The comprehensive ALPN report now has a regression for unreachable TCP/QUIC targets where every SPDY probe is inconclusive; the report retains that state and its retry recommendation. Formatting, the focused test, and the serialized locked all-workspace/all-features/all-targets run pass with PostgreSQL configured. Project-wide coverage measures 58,631/59,163 lines (99.100789%; 532 uncovered), reported locally at `/tmp/cipherrun-cov-alpn-inconclusive-report-summary.json`; 100% remains open.

HTTP banner detection now exercises the HTTP retry after an empty read timeout through an ephemeral local peer. The timeout policy is unchanged; the internal HTTP port hint is passed explicitly so the branch can be tested without binding to a fixed or privileged port. Formatting, the focused test, and the serialized locked all-workspace/all-features/all-targets run pass with PostgreSQL configured. Coverage measures 58,638/59,171 lines (99.099221%; 533 uncovered), reported locally at `/tmp/cipherrun-cov-http-hint-timeout-summary.json`; the denominator grew by 8 executable lines and this branch is covered. Project-wide 100% remains open.

ROBOT network fixtures now exercise confirmed Bleichenbacher alert behavior and a weak response-divergence oracle through the public probe flow. Formatting, the focused local-peer test, and the serialized locked all-workspace/all-features/all-targets run pass with PostgreSQL configured. Coverage measures 58,641/59,171 lines (99.104291%; 530 uncovered); `src/vulnerabilities/robot.rs` now covers the vulnerable and weak-oracle result paths. The report is local at `/tmp/cipherrun-cov-robot-classifications-summary.json`; project-wide 100% remains open.

Early Data replay tests now cover malformed resumed TLS handshakes and the inconclusive replay outcome after TLS 1.3 itself succeeds. Both focused loopback tests and the serialized locked all-workspace/all-features/all-targets run pass with PostgreSQL configured. Coverage measures 58,648/59,171 lines (99.116121%; 523 uncovered); `src/vulnerabilities/early_data.rs` has three uncovered lines remaining. The report is local at `/tmp/cipherrun-cov-early-data-inconclusive-branches-summary.json`; project-wide 100% remains open.

Early Data replay now also tests retrying after an unreachable address and the final inconclusive result when later resumed probes fail. Formatting, the focused two-IP TLS regression, and the serialized locked all-workspace/all-features/all-targets run pass with PostgreSQL configured. `src/vulnerabilities/early_data.rs` is fully covered (286/286 lines); project-wide coverage measures 58,652/59,171 lines (99.122881%; 519 uncovered), reported locally at `/tmp/cipherrun-cov-early-data-replay-retry-summary.json`. Project-wide 100% remains open.

ROBOT response-record tests now cover timeout, oversized-record, and truncated-body outcomes; the local peer fixture also sends ServerHelloDone separately to exercise fragmented handshake reads. Formatting, all 20 focused ROBOT tests, and the serialized locked all-workspace/all-features/all-targets run pass with PostgreSQL configured. Coverage measures 58,656/59,171 lines (99.129641%; 515 uncovered), reported locally at `/tmp/cipherrun-cov-robot-response-paths-summary.json`. Project-wide 100% remains open.

Mass-scan summary tests now cover results without ratings or certificate data, and JSON export tests exercise compact formatting. Formatting, all 18 focused mass-scanner tests, and the serialized locked all-workspace/all-features/all-targets run pass with PostgreSQL configured. Coverage measures 58,660/59,171 lines (99.136401%; 511 uncovered); `src/scanner/mass.rs` no longer has uncovered summary or JSON export lines. The report is local at `/tmp/cipherrun-cov-mass-summary-paths-summary.json`; project-wide 100% remains open.

Mass scans now exercise terminal progress setup, filter behavior with no filters and with an empty certificate chain, and successful scanner construction through both serial and parallel paths using a refused loopback port with probe-status mode. Formatting, the focused tests, and the serialized locked all-workspace/all-features/all-targets run pass with PostgreSQL configured. Coverage measures 58,667/59,171 lines (99.148231%; 504 uncovered); `src/scanner/mass.rs` has no uncovered scan-result paths. The report is local at `/tmp/cipherrun-cov-mass-valid-scan-path-summary.json`; project-wide 100% remains open.

The ALPN loopback fixture now runs a comprehensive report after completing negotiated and unnegotiated TCP probes. It verifies SPDY was conclusively not negotiated while the TCP-only fixture leaves HTTP/3 inconclusive. The focused TLS test and serialized locked all-workspace/all-features/all-targets run pass with PostgreSQL configured. Coverage measures 58,670/59,171 lines (99.153301%; 501 uncovered); the comprehensive-report SPDY success branch is exercised. The report is local at `/tmp/cipherrun-cov-alpn-comprehensive-local-summary.json`; project-wide 100% remains open.

ClientHello timestamp generation now shares one tested Unix-time conversion helper, including pre-epoch and out-of-range behavior. Impossible length-overflow checks on bounded Rust slices and vectors were removed while TLS protocol length validation remains. Formatting and the serialized locked all-workspace/all-features/all-targets coverage run pass with PostgreSQL configured. Coverage measures 58,672/59,164 lines (99.168413%; 492 uncovered), reported locally at `/tmp/cipherrun-cov-shared-timestamp-summary.json`. Project-wide 100% remains open.

Mass scanning now has a regression test for a closed concurrency semaphore, verifying that the worker returns a bounded scan error and never starts network work. The focused case and serialized locked all-workspace/all-features/all-targets coverage run pass with PostgreSQL configured (5,319 main-crate unit tests). Coverage measures 58,678/59,164 lines (99.178555%; 486 uncovered), reported locally at `/tmp/cipherrun-cov-closed-mass-semaphore-summary.json`; `src/scanner/mass.rs` now has only two unhit progress-template fallback lines. Project-wide 100% remains open.

ALPN length accumulation now uses a checked helper with a direct overflow regression test, preserving the same error when an aggregate protocol vector exceeds the machine-size limit. Formatting and the serialized locked all-workspace/all-features/all-targets coverage run pass with PostgreSQL configured (5,320 main-crate unit tests). Coverage measures 58,683/59,168 lines (99.180300%; 485 uncovered), reported locally at `/tmp/cipherrun-cov-closed-semaphore-alpn-summary.json`; the ALPN aggregate-overflow error path is covered. Project-wide 100% remains open.

Multi-IP scans now share a tested result constructor for semaphore-closure failures, confirming a zero-duration failed result with no scan findings. The focused case and serialized locked all-workspace/all-features/all-targets coverage run pass with PostgreSQL configured (5,321 main-crate unit tests). Coverage measures 58,690/59,171 lines (99.187102%; 481 uncovered), reported locally at `/tmp/cipherrun-cov-closed-multi-ip-semaphore-summary.json`. Project-wide 100% remains open.

Vulnerability summary formatting now writes each reviewed output line as one source-level operation; the existing rendering test verifies the exact severity padding and both advisory notices. Formatting and the serialized locked all-workspace/all-features/all-targets coverage run pass with PostgreSQL configured (5,321 main-crate unit tests). Coverage measures 58,683/59,160 lines (99.193712%; 477 uncovered), reported locally at `/tmp/cipherrun-cov-summary-display-summary.json`; the summary display's macro-expanded lines no longer appear as false uncovered entries. Project-wide 100% remains open.

The requested-vulnerability summary event is now a single source-level tracing invocation; its structured-event test verifies counts, outcome, and that findings are not emitted. Formatting and the serialized locked all-workspace/all-features/all-targets coverage run pass with PostgreSQL configured (5,321 main-crate unit tests). Coverage measures 58,683/59,156 lines (99.200419%; 473 uncovered), reported locally at `/tmp/cipherrun-cov-vulnerability-summary-event-summary.json`. Project-wide 100% remains open.

STARTTLS negotiation failure handling is exercised through SSLv2, legacy TLS, TLS 1.2, and TLS 1.3 probes using a local peer that closes during its SMTP greeting. The focused case and serialized locked all-workspace/all-features/all-targets coverage run pass with PostgreSQL configured (5,322 main-crate unit tests). Coverage measures 58,682/59,156 lines (99.198729%; 474 uncovered), reported locally at `/tmp/cipherrun-cov-starttls-failure-probes-summary.json`; LLVM still lists several closing-brace lines in these branches as unhit despite their return statements executing. Project-wide 100% remains open.

TCP connection error conversion now has a focused test proving non-refusal I/O failures preserve their original kind and message while the existing loopback test covers connection refusal. Formatting and the serialized locked all-workspace/all-features/all-targets coverage run pass with PostgreSQL configured (5,323 main-crate unit tests). Coverage measures 58,684/59,157 lines (99.200433%; 473 uncovered), reported locally at `/tmp/cipherrun-cov-tcp-connect-error-mapping-summary.json`; `src/utils/network.rs` has no uncovered lines. Project-wide 100% remains open.

Certificate parsing now tests the mTLS parser selection path with a generated client certificate and a closed loopback destination. Formatting and the serialized locked all-workspace/all-features/all-targets coverage run pass with PostgreSQL configured (5,324 main-crate unit tests). Coverage measures 58,685/59,157 lines (99.202123%; 472 uncovered), reported locally at `/tmp/cipherrun-cov-mtls-certificate-parser-summary.json`; the mTLS branch in `src/scanner/phases/certificate_phase.rs` is covered. Project-wide 100% remains open.

The OpenSSL certificate-phase fixture now supplies CA, mTLS certificate, and client-key paths, exercising conversion of all configured client options. The focused test and serialized locked all-workspace/all-features/all-targets coverage run pass with PostgreSQL configured (5,324 main-crate unit tests). Coverage measures 58,688/59,157 lines (99.207194%; 469 uncovered), reported locally at `/tmp/cipherrun-cov-openssl-client-options-summary.json`. Project-wide 100% remains open.

X25519 key generation and public-key derivation now share a tested error conversion that preserves the failing operation in diagnostics; the test injects each `ring` failure deterministically. Formatting, the focused test, and the serialized locked all-workspace/all-features/all-targets run pass with PostgreSQL configured. Coverage measures 58,700/59,163 lines (99.217416%; 463 uncovered), reported locally at `/tmp/cipherrun-cov-x25519-errors-summary.json`. Project-wide 100% remains open.

Scanner initialization now has a regression test for an IP-literal target when custom DNS resolvers are configured, verifying that it validates and retains the IP without performing DNS resolution. Formatting, the focused test, and the serialized locked all-workspace/all-features/all-targets run pass with PostgreSQL configured. Coverage measures 58,702/59,163 lines (99.220797%; 461 uncovered), reported locally at `/tmp/cipherrun-cov-custom-resolver-ip-summary.json`. Project-wide 100% remains open.

The scanner connectivity completion event now uses one source-level tracing invocation; existing connected and unreachable probe tests verify its outcomes and structured fields. Formatting and the serialized locked all-workspace/all-features/all-targets run pass with PostgreSQL configured. Coverage measures 58,702/59,157 lines (99.230860%; 455 uncovered), reported locally at `/tmp/cipherrun-cov-service-connectivity-events-summary.json`. Project-wide 100% remains open.

Preflight collection now has a loopback TLS regression test for successful handshake capture, complementing the existing failure-path test. Formatting, the focused test, and the serialized locked all-workspace/all-features/all-targets run pass with PostgreSQL configured. Coverage measures 58,708/59,157 lines (99.241003%; 449 uncovered), reported locally at `/tmp/cipherrun-cov-preflight-success-summary.json`. Project-wide 100% remains open.

The monitor shutdown integration now sends both SIGTERM and SIGINT to the real CLI process and verifies the received-signal event on stderr. Formatting, both focused shutdown cases, and the serialized locked all-workspace/all-features/all-targets run pass with PostgreSQL configured (5,316 main-crate tests passed, 11 ignored). Coverage measures 58,709/59,157 lines (99.242693%; 448 uncovered), reported locally at `/tmp/cipherrun-cov-monitor-sigint-summary.json`. Project-wide 100% remains open.

The ALPN unit tests now exercise a successful local TLS handshake where the server selects no ALPN protocol, verifying the production probe returns `NotNegotiated`. The focused instrumented test and the serialized locked all-workspace/all-features/all-targets coverage run pass with PostgreSQL configured (5,317 main-crate tests passed, 11 ignored). Coverage remains 58,709/59,157 lines (99.242693%; 448 uncovered), reported locally at `/tmp/cipherrun-cov-alpn-no-negotiation-summary.json`; LLVM counts the executed assignment but still marks its closing-brace line uncovered. Project-wide 100% remains open.

The duplicate-IP scan test now runs with a WARN-level tracing subscriber, and the duplicate-result warning uses one source line so LLVM does not count the tracing macro's metadata lines as uncovered. Formatting and the serialized locked all-workspace/all-features/all-targets coverage run pass with PostgreSQL configured (5,317 main-crate tests passed, 11 ignored). Coverage measures 58,709/59,155 lines (99.246049%; 446 uncovered), reported locally at `/tmp/cipherrun-cov-duplicate-ip-summary.json`. Project-wide 100% remains open.

Legacy TLS probe-result classification is now isolated so a write-side `ConnectionReset` can be tested deterministically; the test verifies that a peer refusal maps to `NotSupported`. Formatting, the focused test, and the serialized locked all-workspace/all-features/all-targets coverage run pass with PostgreSQL configured (5,318 main-crate tests passed, 11 ignored). Coverage measures 58,720/59,165 lines (99.247866%; 445 uncovered), reported locally at `/tmp/cipherrun-cov-legacy-handshake-reset-summary.json`. Project-wide 100% remains open.

Session-resumption feature detection now returns its optional results directly because both underlying probe paths are infallible; removing the redundant `Result` wrapper also removes an unreachable fallback. The full locked all-workspace/all-features/all-targets LLVM run passes with PostgreSQL configured (5,318 main-crate tests passed, 11 ignored). Coverage measures 58,719/59,163 lines (99.249531%; 444 uncovered). The full report and missing-line list are local at `/tmp/cipherrun-cov-current-workspace.json` and `/tmp/cipherrun-cov-current-workspace-missing.txt`; project-wide 100% remains open.

Mass-scanner progress styles now assert their constant templates parse, and multi-IP scans acquire permits directly because their locally owned semaphore cannot be closed. The focused `scanner::` test suite passes (297 tests); formatting passes. Full-workspace coverage is pending for this change, and the 100% target remains open.

Signature enumeration now propagates fixed ClientHello construction errors instead of converting impossible fixed-vector length failures into inconclusive probe results. The focused signature tests pass (67 tests), and formatting passes. Full-workspace coverage is pending; the 100% target remains open.

OpenSSL STARTTLS selection no longer repeats a Telnet enum fallback that cannot occur when the explicit protocol field is absent. The focused certificate-phase tests pass (25 tests), and formatting passes. Full-workspace coverage is pending; the 100% target remains open.

The latest full locked workspace/all-features/all-targets LLVM run passes with PostgreSQL configured (5,321 main-crate tests passed, 11 ignored) and measures 59,160/59,581 lines (99.29%; 421 uncovered). A local QUIC/HTTP3 server test verifies a completed request through the production probe; HTTP/3 success and connection/request error classification are tested. The multi-IP scanner's per-address runtime-error mapping is now isolated and tested, covering both the error result and empty fallback scan data. Full JSON and missing-line reports are retained locally at `/tmp/cipherrun-cov-after-multiip-result-helper.json` and `/tmp/cipherrun-cov-after-multiip-result-helper-missing.txt`; project-wide 100% remains open.

A loopback-only certificate-phase test now exercises the default OpenSSL client when its local TLS endpoint refuses the connection, without relying on external networking. The focused test and a serialized, locked all-workspace/all-features/all-targets LLVM coverage run pass with PostgreSQL configured. Coverage measures 59,160/59,579 lines (99.29%; 419 uncovered). The full report is local at `/tmp/cipherrun-cov-after-openssl-default-serial.json`; project-wide 100% remains open.

Certificate-phase tests now also cover the system trust-store validation path and phone-out revocation handling for a generated certificate with no OCSP or CRL endpoints (so the test stays offline). The focused certificate-phase suite passes serially (28 tests), and the serialized, locked all-workspace/all-features/all-targets LLVM coverage run passes with PostgreSQL configured. Coverage measures 59,160/59,569 lines (99.31%; 409 uncovered); the current missing-line report is local at `/tmp/cipherrun-cov-cert-branches-text.txt`. Project-wide 100% remains open.

Coverage instrumentation for `IntoleranceTester::extract_dh_prime` now keeps its async loopback DHE handshake and successful DH-prime extraction attributable to the production method. The focused LLVM test `test_extract_dh_prime_from_local_dhe_handshake` passes. The full workspace rerun is still unverified: the first attempt had three transient subprocess-spawn failures (the affected tests pass individually), and a clean retry was blocked by the coverage target's missing `CACHEDIR.TAG` and a compiler `SIGKILL` under concurrent host load. The last completed full-workspace measurement remains 99.31% (409 uncovered) before this attribution change; 100% remains open.

DHE extraction now routes its three OpenSSL conversion failures through one tested diagnostic mapper, preserving which operation failed. The focused stable Rust test passes, and formatting plus `git diff --check` pass. The instrumented run has not completed: `rustc` received `SIGKILL` while compiling `sqlx-sqlite` under concurrent host load. The last completed full-workspace measurement remains 99.31% (409 uncovered), before the DHE coverage and error-mapping changes; project-wide 100% remains open.

The DHE async coverage attribution and error mapper are now verified in a full serialized locked workspace/all-features/all-targets LLVM run with PostgreSQL configured: 5,325 main-crate unit tests passed, 11 were ignored, and coverage measures 59,158/59,552 lines (99.33%; 394 uncovered). The focused error-mapping test also passes under LLVM. Updated full JSON and text reports are local at `/tmp/cipherrun-cov-dh-final.json` and `/tmp/cipherrun-cov-dh-final-text.txt`. Remaining DHE locations are the handshake-failure return and blocking-task join-error path; project-wide 100% remains open.

With Swagger disabled at compile time, a configured Swagger UI now has a focused test that verifies the emitted structured WARN event and its stable reason. The focused LLVM test passes. This branch is included in the outstanding coverage work; it does not change the last complete workspace result (99.33%, 394 uncovered), and project-wide 100% remains open.

Swagger route construction now also has a feature-enabled test; the focused `--all-features` LLVM test passes alongside the feature-disabled structured-warning test. These are configuration-specific checks, not a replacement for the complete workspace coverage run; the 100% target remains open.

The latest serialized, locked workspace/all-features/all-targets LLVM run passes with PostgreSQL configured: 5,326 main-crate unit tests passed, 11 were ignored, and all workspace targets completed. It measures 59,157/59,550 lines (99.34%; 393 uncovered). The run log and workspace missing-line report are local at `/tmp/cipherrun-cov-84707bd-full.log` and `/tmp/cipherrun-cov-84707bd-workspace-missing.txt`; 100% remains open.

`VulnerabilitySummary` now has a focused formatter test with all severity buckets populated and both inconclusive and not-executed checks. The stable Rust test and focused LLVM test pass. The remaining reported lines in this formatter are closing-brace source mappings; they are still counted in the project-wide target until a complete rerun confirms otherwise.

The OpenSSL certificate-fetch JoinError mapping is now a named production boundary and has a focused test that simulates a blocking-task panic. The stable Rust and LLVM tests pass; the full-workspace coverage total has not yet been rerun after this change.

Monitor startup now accepts an internal signal-registration operation so its failure path can be tested without manipulating process-wide OS signal handlers. The test verifies that startup returns the original diagnostic, clears the running flag, and emits the structured `monitor.start.failed` event. Stable and focused LLVM tests pass; the full coverage matrix is pending for this change.

After adding the monitor signal-registration failure test, both clean-profile workspace matrices passed: `--all-features --all-targets` (5,329 passed, 11 ignored) and default features `--all-targets` (5,312 passed, 11 ignored), each with PostgreSQL configured. Their combined LLVM profile covers feature-gated Swagger and logging paths and measures 59,173/59,563 lines (99.34%; 390 uncovered). Logs and the combined missing-line report remain local at `/tmp/cipherrun-cov-9749347-clean-all-features.log`, `/tmp/cipherrun-cov-9749347-clean-default.log`, and `/tmp/cipherrun-cov-9749347-clean-merged-missing.txt`. The 100% target remains open.

HTTP/3 failure accounting now has a focused test that feeds timeout, connection, and request errors through the same counter update used by production. This verifies each category without depending on which transport error a host happens to return for a closed UDP port. The stable and focused LLVM tests pass; the full matrix is pending after this change.

The clean-profile workspace matrices were rerun after isolating HTTP/3 failure counting: `--all-features --all-targets` passed 5,330 tests (11 ignored), and default features `--all-targets` passed 5,312 tests (11 ignored). Their combined LLVM report is 59,186/59,574 lines (99.34%; 388 uncovered); the detailed local list is `/tmp/cipherrun-cov-a818e51-clean-merged-missing.txt`. Project-wide 100% remains open.

Monitor failure logging now routes scan-cycle results through one tested boundary, and SIGTERM/SIGINT registration errors use a shared tested mapper. The 33 daemon unit tests pass under stable Rust and the focused LLVM run; full-workspace coverage is pending after this change.

At commit `998b57e7`, clean local LLVM coverage runs passed across the full locked workspace with all features and all targets (5,330 passed, 11 ignored) and the default feature set (5,313 passed, 11 ignored). The merged report covers 59,189 executable source lines with 383 missed (99.35% line coverage; 99.67% functions). Monitor cycle failure and signal-setup diagnostics are exercised by focused tests. Remaining uncovered regions are listed in `/tmp/cipherrun-cov-998b57e-merged-missing.txt`; project-wide 100% coverage remains open.

Monitor scan edge cases now cover certificate changes with alerts disabled, unchanged certificates with change alerts enabled, and a scan racing with domain removal. The nine focused monitor scan tests pass. A local LLVM report that combines the previous full-workspace profile with these focused runs now records 59,189 executable lines with 380 missed (99.36%); this is incremental evidence, not a clean full-workspace rerun. Project-wide 100% coverage remains open.

GREASE response reading now has bounded-timeout tests for a silent peer and for a timeout after receiving a partial TLS record; the production timeout remains 10 seconds. These focused tests passed before the coverage target was cleaned. A repeat focused run and a clean full-workspace run were blocked when `rustc` was terminated with SIGKILL during recompilation, before the tests ran. The latest completed full workspace baseline remains 59,079/59,454 lines (99.37%; 375 uncovered) from the default-feature matrix; the GREASE change is not yet included in a complete coverage measurement. Project-wide 100% remains open.

The TCP ALPN probe now also has a loopback test where the peer accepts TCP and closes before completing TLS; the probe reports `Inconclusive`. This test and the 10 focused GREASE response tests pass with a feature-reduced test build (`api,email,monitoring,pqc,db-sqlite,db-postgres,rustls`, using system OpenSSL and excluding the vendored OpenSSL feature). Formatting passes. These are focused behavioral checks, not a full coverage run; the latest complete global measurement remains 99.37% (375 lines uncovered), and project-wide 100% remains open.

DH-prime extraction now offers ECDHE suites so successful ECDHE handshakes can be classified as having no finite-field DH prime; only cipher names beginning with `DHE-` enter DH-key extraction. Local TLS tests cover DHE success, ECDHE classification, handshake failure, and blocking-task panic mapping. The serialized locked workspace/all-targets LLVM run passes (5,338 main-crate tests passed, 11 ignored; integration and other workspace targets pass). Coverage measures 59,193/59,566 lines (99.37%; 373 uncovered). The detailed report is local at `/tmp/cipherrun-cov-dh-ecdhe-full.txt`; project-wide 100% remains open.

Scanner SNI tests now exercise reverse-PTR use only after a forward DNS match and random-SNI fallback when that validation fails, using a local DNS fixture. The focused test passes with the feature-reduced Rust test build. A fresh full LLVM rerun after this test addition has not completed: `rustc` was SIGKILLed while compiling the integration target, before tests ran. The last completed full workspace measurement remains 59,193/59,566 lines (99.37%; 373 uncovered); 100% remains open.

Protocol probing now has a loopback SMTP fixture that completes STARTTLS and verifies SSLv2, legacy TLS, TLS 1.2, and TLS 1.3 probes each send a ClientHello after successful negotiation. The focused test and the full locked workspace/all-targets LLVM matrix passed with PostgreSQL configured. Coverage measures 58,869/59,184 lines (99.47%; 315 uncovered). The missing-line report is local at `/tmp/cipherrun-cov-starttls-99-47.txt`; project-wide 100% coverage remains open.

Blocking TLS probes now use one shared task-await helper that preserves operation context and reports aborted worker tasks consistently. Its abort path has a deterministic test; the full locked workspace/all-targets LLVM matrix passes with PostgreSQL configured (5,357 unit tests passed, 11 ignored, plus workspace integration tests and benches). Coverage measures 58,877/59,183 lines (99.48%; 306 uncovered; 9 functions uncovered). The missing-line report is local at `/tmp/cipherrun-cov-blocking-helper-99-48.txt`; project-wide 100% coverage remains open.

Opossum handshake result classification now has direct tests for success, TLS failure, timeout, and control-probe reachability. Its local TLS fixture delays the first handshake so the parser timeout case is deterministic. The full locked workspace/all-targets LLVM matrix passes with PostgreSQL configured (unit tests, integrations, and benches); coverage measures 58,893/59,194 lines (99.49%; 301 uncovered). The missing-line report is local at `/tmp/cipherrun-cov-opossum-99-49.txt`; project-wide 100% coverage remains open.

ROBOT now has a loopback test that keeps the peer silent after ClientHello and verifies a read timeout is recorded as a missing sample. The focused test passes normally and under LLVM instrumentation; the accumulated missing-line report no longer lists the timeout branch. This is incremental coverage evidence, not a new full-workspace measurement; the last complete matrix remains 99.49% with project-wide 100% open.

ROBOT probe-result handling now centralizes transient error logging and missing-sample conversion, with a test for the structured error path. Local TCP fixtures cover peer reset and timeout outcomes; all 24 focused ROBOT tests pass. Formatting passes; a fresh complete coverage matrix is still pending.

The ROBOT error-path test now captures JSON logs and asserts the stable event name, probe vector, safe error code, and missing-sample outcome. The focused LLVM-instrumented test passes. The most recent complete workspace matrix (before this assertion-only refinement) passed at 99.49% line coverage with 300 lines pending; a full remeasurement remains necessary.

Focused production-path coverage tests now exercise the cached BEAST no-evidence verdict and the ROBOT transient-error event through dedicated test modules. The `production_coverage_tests` filter passes 17 tests; its aggregate is intentionally not used as a project-wide score. A clean full-workspace matrix is still required.

ROBOT now emits its transient-failure event from one structured macro invocation, and cached BEAST diagnostics use a named no-evidence message constant. The 18-test `production_coverage_tests` LLVM-filtered run passes after these refinements. The most recent complete workspace matrix remains 99.49% (300 uncovered); remeasurement of these changes is pending.

The full workspace LLVM matrix after `3564c8c6` reports 99.50% line coverage (294 uncovered). The 23-test focused LLVM run now covers BEAST cache outcomes with no evidence, conclusive GCM evidence, and vulnerable CBC evidence, and exercises the inner SSL 3.0 setup/handshake classifications through deterministic inputs plus a local peer. Its file report confirms the cached BEAST branch that skips the no-evidence override. The workspace matrix must be rerun to measure the aggregate change; other BEAST and protocol probe branches remain.

An end-to-end API lifecycle test now launches the CLI server, verifies the loopback health endpoint, sends SIGTERM, and checks structured startup/shutdown events plus bootstrap-token redaction. The focused stable Rust test passes. Two full LLVM coverage attempts were terminated by SIGKILL during compilation before tests ran, so the latest valid global measurement remains 59,323/59,537 lines (99.64%; 214 uncovered) from `/tmp/cipherrun-cov-alerts.json`; the lifecycle test's effect on global coverage is unmeasured and the 100% goal remains open.
