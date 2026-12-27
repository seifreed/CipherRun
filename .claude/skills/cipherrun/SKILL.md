---
name: cipherrun
description: How to build and run CipherRun, the Rust TLS/SSL scanner in this repo. Covers scan modes, flag cheat-sheet, PQC checks, STARTTLS/MX, outputs and exit codes, subcommands, and the gotchas that produce wrong conclusions. Use when scanning a host, reproducing a scanner result, comparing with SSL Labs/sslscan/testssl, or explaining CipherRun output.
---

# Using CipherRun

## Build and run

```bash
cargo build --release --bin cipherrun     # binary: target/release/cipherrun
./target/release/cipherrun --help         # authoritative flag list
```

When several agents share the tree, copy the binary to your own directory before
scanning so another build does not replace it mid-run.

## Targets

```bash
cipherrun example.com                  # host (port 443)
cipherrun example.com:8443             # host:port
cipherrun https://example.com:8443     # http(s) URL: scheme, host, port only (a path, query or credentials are rejected)
cipherrun -f targets.txt               # mass scan, one target per line (each host:port once, however spelled)
cipherrun -f targets.txt --parallel --max-parallel 5   # concurrent (--max-parallel needs --parallel)
cipherrun --cidr 192.0.2.0/28          # every address in a range
cipherrun --asn AS13335                # every prefix of an ASN (via RIPEstat)
cipherrun --mx example.com             # every MX host on port 25 (SMTP STARTTLS)
cipherrun --mx example.com --port 465  # SMTPS: implicit TLS on 465; any other --port uses STARTTLS
```

- `-f`/`--asn`/`--cidr` and `--scan-all-ips` write only the JSON collection and refuse
  `--compliance`, `--policy` and `--store` (no per-target verdicts there); `--mx` supports them.
- `--mx` grades the domain as its weakest MX host, each graded alone (an
  Unverified host is skipped; all Unverified = domain Unverified); the protocol
  rows list TLS 1.2/1.3 only when every MX host accepts them, a deprecated
  protocol when any host does (same rule as multi-IP hosts).
  A domain with no MX, or only a null MX `.` (RFC 7505, e.g. `example.com`),
  exits 1 with `Error: DNS resolution failed for <domain>: No MX records found ...`.
- Private and loopback addresses are refused (SSRF guard). Pass `--allow-private`
  or `--allow-cidr <CIDR>` only for authorized internal targets. "Private" is
  every IANA special-purpose block marked not globally reachable (e.g.
  `192.0.0.0/24` except `.9`/`.10`, `198.18.0.0/15`, `2001::/23` except its
  anycast/AMT/AS112/ORCHIDv2 entries, `3fff::/20`, `5f00::/16`).
  The check covers the addresses actually connected to: with `-4` a private
  AAAA (e.g. `::1`) no longer refuses the scan; any private A still does.
- A hostname resolving to several IPs is scanned per IP, then aggregated
  conservatively: SSLv2/SSLv3/TLS 1.0/1.1 rows are "Supported" when any
  address accepts them, TLS 1.2/1.3 rows only when every address does. Use `--first-ip-only` for one address, or `--ip <IP>` to pin one
  (refused with `--cidr`/`--asn`/`--mx`; with `-f` every listed name is scanned at that IP).
  Client simulations, intolerance, ALPN and per-protocol heartbeat / secure
  renegotiation / resumption are merged worst-case, signature schemes, client CAs
  and CDN / load-balancer evidence as a union (differing JA3S/JARM: per-IP in inconsistencies); HTTP headers come from the lowest-scoring address with every address's issues and the shortest HSTS (`HttpHeaders` inconsistencies list per-IP grades/tests/redirects) (a client failing on one address fails, naming it); check `scan_metadata.inconsistencies` to see which address differs. Vulnerability details that differ per address (or MX host) are prefixed with it (`192.0.2.1: Not run: ...; 192.0.2.2: Not vulnerable`).
- If the scanner's DNS fails in a sandbox, resolve the name yourself and pass `--ip`.
- Unicode IDNs (`bücher.de`, also in `--mx`, `--sni-name`, `-f`, the API) are
  converted to punycode (`xn--bcher-kva.de`) at input; results, SNI and cert
  matching use that ASCII form. IDNA-invalid names are rejected; homographs are not.

## What a scan runs

Running `cipherrun host` without flags runs the default baseline: protocols,
every cipher suite, certificate, rating, client simulation and TLS intolerance
probes. Focus flags narrow the scan, and `--full` widens it. The baseline
runs no vulnerability check, so `--fail-on` (like `--compliance`/`--policy`)
turns a scan that selects none into a full scan.

| Goal | Flags |
|---|---|
| Protocols only | `-p` |
| Ciphers per protocol / server preference | `-E`, `-P`, `-e` |
| Vulnerabilities (all) | `-U` (single checks: `-H` Heartbleed, `-I` CCS, `--robot`, `-B` BREACH, `-O` POODLE, `-W` SWEET32, `-A` BEAST, `-L` Lucky13, `--freak`, `-J` Logjam, `-D` DROWN, `--winshock`, ...) |
| HTTP security headers (refused with `-t`/`--rdp`/port 3389/`--mx`: no HTTPS there) | `--headers` |
| HSTS preload list status (sends the hostname to hstspreload.org; opt-in; a parent entry with includeSubDomains counts, "via <parent>") | `--hsts-preload` |
| Key exchange groups / sig algs / client CAs | `--show-groups`, `--show-sigs`, `--show-client-cas` (CA names RFC 4514, e.g. `CN=X,O=Y`; hex DER only if undecodable; TLS 1.3-only and ECDSA/DSA servers covered; "none" only after a full handshake, else inconclusive; the default scan also reports `client_auth` none/optional/required, and `required` marks answered client simulations "Client certificate required") |
| Post-quantum readiness | `--pq-readiness` (also in `--full`) |
| QUIC / HTTP/3 probe | `--quic` |
| Encrypted ClientHello verdict (own section / `ech` JSON) | `--ech` |
| Everything | `--full` |
| Intensity presets | `--profile safe\|standard\|aggressive` |

## Post-quantum (PQC)

```bash
cipherrun example.com --pq-readiness --show-groups
cipherrun pqc --ssh /etc/ssh/sshd_config --vpn wg0.conf --code ./src   # offline config/code audit
cipherrun pqc --ssh-host github.com [--ssh-port 22] [--json]           # live SSH KEXINIT probe (--ssh-port must match a host:port)
```

- `pqc --ssh sshd_config` without a `KexAlgorithms` line assumes the
  OpenSSH 10.0 default (ML-KEM/sntrup first + classical, score 50) and says
  so; confirm the real list with `sshd -T`.
- `pqc --vpn wg0.conf`: a WireGuard `[Peer]` without `PresharedKey` is a
  finding (X25519 only); a PSK on every peer = PQC-safe, score 100, exit 0.
- `pqc --ssh-host` reads the server KEXINIT only (no login): PQ hybrid kex
  offered yes/no, server-preferred kex, HNDL exposure high/partial/mitigated,
  exit 2 unless mitigated (1 = an address could not be probed). Its network flags (`--allow-private`, `--proxy`,
  `-4`/`-6`, `--resolvers`, timeouts) and `-v`/`--logfile`/`--color` may go before or after `pqc`. Server order is a preference; the client's order
  decides what is negotiated.
- It probes every resolved address (max 4 at once, IPv4 then IPv6); the
  summary is the worst address, JSON `addresses[]` has each one,
  `addresses_differ` flags disagreement, `failed_addresses > 0` also exits 1;
  a family that is wholly unreachable (no route/timeout, not refused) while
  the other answers is listed as `family_unreachable` and not counted.
- `--proxy socks5://[user:pass@]host[:1080]` works for this probe only (local
  DNS, every address via the proxy); `socks5h://` lets the proxy resolve the
  name (one address, `-4`/`-6`/`--resolvers` refused). Failures print `Error: SSH probe of
  <host> failed: <reason>` (no raw server data, no credentials).
- TLS scans accept `--proxy socks5://` / `socks5h://` too: every TCP probe and
  the `--headers` request tunnel through it; `socks5h://` sends the hostname
  and scans one address, gate probe included (reported IP may differ from
  what the proxy reached); with `--ip` every proxy (socks5h and the HTTP
  CONNECT `--headers` and `redirection` route requests too) is asked for that
  address; the `redirection` test is measured behind SOCKS too;
  `-4`/`-6`/`--resolvers` with socks5h need `--ip` (or an IP target), else refused;
  `--ssl-native` (openssl s_client, HTTP CONNECT only) fails explicitly under
  SOCKS instead of bypassing it; `--quic` (UDP) never uses a proxy.
  `HTTP_PROXY`/`HTTPS_PROXY` are ignored by the header, OCSP/CRL and AIA
  requests (they are pinned to SSRF-checked addresses); only `--proxy` applies.

- `--show-groups` probes one group at a time. TLS 1.2 DHE with the server's
  own prime is not ffdhe support, and a DHE fallback never counts as curve
  or PQ support (it once made DHE-only servers list every group).
  Curves OpenSSL could not prove come from raw TLS 1.2 ClientHellos read up
  to the ServerKeyExchange (RC4/3DES-only ECDHE servers, ecc384-style servers
  needing two curves offered, and OpenSSL TLS 1.2 ECDSA servers that refuse
  x25519/P-384 alone without the certificate's curve); first IP only.
  A ServerHello picking a suite outside that ECDHE-only offer stops discovery
  as inconclusive ("the list may be incomplete"), never as a refusal.
- Groups probed: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, pure
  ML-KEM, and the retired X25519Kyber768Draft00 (raw ClientHello, first IP
  only, since OpenSSL 3.5 cannot offer it; accepted => "disable it" advice).
  Any PQ group the linked OpenSSL cannot offer (all ML-KEM on a system
  OpenSSL < 3.5) gets the same raw probe.
  The TLS 1.3 protocol probe also offers the ML-KEM groups (after the
  classical ones, x25519 key share only), so an X25519MLKEM768-only server
  shows TLS 1.3 supported; its TLS 1.3 cipher enumeration is retried with
  the ML-KEM groups when every classical-group probe is refused. The
  certificate fetch and the OpenSSL probes offer pure ML-KEM-768/1024 too, so
  a pure-ML-KEM server's certificate is analysed, and the TLS 1.3 GREASE
  hellos list them too (HRR, not "baseline refused"); browser client sims and
  the HTTP header request still fail there, as real browsers do.
- The PQC assessment reports a score, a level (None/Partial/Hybrid/Full),
  `pq_safe_groups`, the HNDL ("harvest now, decrypt later") risk and recommendations.
  Group enumeration with `measured: false` (every probe failed in transport)
  gives no HNDL / quantum_vulnerable_only verdict, only a "could not be
  measured" recommendation (JSON keeps `false`; CSV/HTML print "Unknown").
- The certificate scores as PQC only with a PQ leaf key and PQ signatures on
  leaf and intermediates: an ECDSA leaf under an ML-DSA CA is classical, and
  an ML-DSA leaf signed by ECDSA gets a "signed with ..." recommendation.
- An inconclusive or untested TLS 1.3 probe gives "TLS 1.3 support could not be
  measured", never "Enable TLS 1.3".
- "Partial" plus an HNDL warning means a PQ hybrid group is offered but classical
  groups can still be negotiated.
- On multi-IP hosts, groups and PQC come from the weakest address.
- `--discover-hosts [--discover-limit N]` (single target): after the scan, sibling
  names from crt.sh + leaf SANs + in-domain MX, resolved (private skipped), up to
  N (25) checked on :443 for X25519MLKEM768/SecP256r1MLKEM768/SecP384r1MLKEM1024.
  JSON `host_discovery`; `pqc` = hybrid/classical/unreachable/unknown/error (error = invalid target name, not a network verdict; cause in the host's `error` field). CT =
  crt.sh + Cert Spotter merged; per-service status in `ct_providers`
  (`ct_crtsh`/`ct_certspotter` ok/unavailable in the terminal); crt.sh often
  502s, Cert Spotter rate-limits (~10 anonymous req). Scope = PSL eTLD+1
  (`alice.github.io` is its own domain). SANs need the certificate phase (not `-p`).
- `chain_size_projection`: offline ML-DSA (FIPS 204) projection of the served
  chain + CertificateVerify, compared with TCP initcwnd (14,600 B) and the QUIC
  anti-amplification limit (3,600 B); an estimate of auth bytes only
  (embedded SCT signatures projected to ML-DSA-44 too, as almond.org counts them).
  ML-DSA, SLH-DSA and composite keys count as already PQC (`leaf_already_pqc`).
- ML-DSA-only servers (TLS 1.3) are detected; certificates show `ML-DSA-65` /
  `SLH-DSA-*` / composite `MLDSA65-ECDSA-P256-SHA512` / `gost2012_256` names,
  not OIDs; an unknown key OID is shown as the OID (logged
  `certificate.public_key.unrecognized`) and never fails the cert phase. A
  DSA, GOST or unknown key (leaf or intermediate) is a Critical
  `UnsupportedKeyAlgorithm` issue and grades T (score 0) even when the chain
  verifies: browsers cannot use it (DSA still passes compliance/policy
  key-size rules at the RSA minimums, but `nist-sp800-131a` SP131A-1.3 fails any
  DSA server key). ML-DSA/SLH-DSA/composite keys are not
  penalised. All client simulations failing against them is
  real: the simulated browsers offer no ML-DSA scheme.
- `--show-sigs` lists 27 schemes (legacy MD5/SHA-1/SHA-224/DSA ones TLS 1.2 only): TLS 1.2 via ServerKeyExchange, TLS 1.3 via a
  one-scheme OpenSSL handshake each (incl. `rsa_pss_pss_*`, `mldsa44/65/87`).
- `client_hello_tolerance`: baseline vs 1800 B X25519MLKEM768 ClientHello in one
  record vs split across two records. `intolerant` = PQ browsers can't connect
  (score -20); `fragmentation_intolerant` = advisory only; `inconclusive` when
  the baseline fails (every probe lists the hybrids and pure ML-KEM without a
  share, so a hybrid- or ML-KEM-only server answers with an HRR and is measured). Middleboxes on the scanner's path can also cause failures.
  Multi-IP: each per-address scan probes its own IP; merged = worst address
  (any intolerant -> intolerant, -20 once; inconclusive only if no address gave
  a clean answer), `addresses[]` sorted by IP, details name them.
- `dnssec`: zone apex via SOA walk, DS/DNSKEY via the configured resolver,
  hickory chain validation (`secure`/`insecure`/`bogus`/`indeterminate`).
  Signed zones are always quantum-vulnerable (no PQ DNSSEC algorithm exists yet);
  alg 5/7 and SHA-1 DS are weak today; `unsigned` = no DNS authenticity.
  DNSSEC-stripping resolver (root fails too) = `indeterminate`, try
  `--resolvers 1.1.1.1`; DNS failure = `inconclusive`. Assessed once per
  hostname per scan: every IP of a multi-IP host carries the same verdict.

## STARTTLS and other transports

```bash
cipherrun -t smtp mail.example.com:587   # also imap, pop3, ftp, ldap, xmpp, psql, mysql, irc, ...
cipherrun --rdp host:3389                # RDP X.224 negotiation, NLA included; failed negotiation / non-RDP = refused, exit 1
cipherrun --nntp / --sieve / --lmtp ...
```

A STARTTLS mode only selects the transport; the same baseline runs over the
upgraded connection; the HTTP-only checks (BREACH, Opossum) are
reported inconclusive "not tested" there. `--starttls-only` only negotiates STARTTLS (first resolved
address, no TLS handshake) and prints one JSON result; scan flags with it
(`--html`, `--mx`, `-U`, `--sni-name`, ...) are rejected.
Every vulnerability probe (GREASE included) negotiates it first and sends
`--sni-name` (or the hostname) as SNI; so do the client simulations, the JA3S/JARM
probes and the ALPN and HTTP/3 probes (HTTP/3 also uses it as `:authority`). `--starttls-injection` probes the
`-t smtp|imap|pop3` protocol on any port; without `-t` it guesses from the
port (25/587/143/110) and calls other ports not applicable. `-U`/`--full`
run it too when `-t smtp|imap|pop3` is set (testssl.sh `-U` does).
STARTTLS and `--mx` port-465 scans get no HTTP/2/"enable ALPN" advice.
SMTP/LMTP say `EHLO`/`LHLO` with the target name (`--xmpphost` is XMPP-only); an IP
target is sent as an address literal (`[192.0.2.1]`, `[IPv6:2001:db8::1]`),
since Exim rejects a bare IPv6 address with 501.
Multi-line STARTTLS replies (`220-`/`234-`) are read whole; plaintext sent after
the acceptance fails with "unexpected byte(s) after the STARTTLS reply" (a
server or middlebox problem, not a TLS verdict).
An XMPP stream error is named (`<host-unknown/>`: pass `--xmpphost <domain>`).
An LDAP StartTLS refusal names the resultCode (`2 (protocolError)`,
`52 (unavailable)`, ...) and the server's diagnosticMessage; an LDAP Notice of
Disconnection (messageID 0) is reported as such, not as a messageID mismatch.
`--cidr`/`--asn` without `--port` use the mode's default port (`-t telnet` 23,
`--rdp` 3389, `-t smtp` 25, ...), else 443.
`host:443 --port 8443` is an error (also per line in `-f`): give the port once or
make both match; `https://host --port 8443` is fine (scheme default is not written).

`cipherrun --mx example.com --pq-readiness --show-groups` adds a "Mail
Transport PQC" table (and `pqc_summary` in the `--json` MX report): per MX
host, hybrid PQ kex yes/no, accepted PQ groups, TLS 1.3 yes/no. `unreachable`
= no TCP to the scanned port (25 is often blocked by ISPs/clouds) — not a server verdict.
Accepted groups are probed one at a time; the `Negotiated` column (JSON
`negotiated_group`, `negotiated_pq`, `client_profile`) is one extra STARTTLS
handshake offering OpenSSL 3.5's default groups in order (profile
`openssl-3.5-default`: X25519MLKEM768, x25519, P-256, x448, P-384, P-521,
ffdhe2048/3072) = what a default Postfix/Exim on OpenSSL 3.5+ would get.
Other MTA TLS stacks can negotiate differently. Single-host scans carry the
same probe as `pqc_readiness.negotiated_group` (HRR noted; TLS 1.2 reads the
ServerKeyExchange curve/DHE prime, `via: server_key_exchange`, always classical;
multi-IP = per-address `addresses` + conservative overall: classical if any
address is, named in `classical_addresses`).
`pqc_readiness.server_group_preference` (profile `classical-first`: x25519
listed before X25519MLKEM768, x25519 key share only) = almond.org's "insists
on PQ": `insists_on_pq` (HRR to the hybrid), `follows_client` (x25519 though
the hybrid is accepted; adds a recommendation, no score change; with
`insists_on_pq` the HNDL text says only non-PQ clients remain exposed),
`classical_only`, `not_applicable` (TLS 1.2), `inconclusive` (no group,
hybrid support unknown — not a negative). A server without x25519 (measured by
group enumeration, e.g. microsoft.com) is probed with its first accepted
P-256/P-384/P-521/x448 listed before the hybrids, key share for it only
(`probe.client_profile` `classical-first-secp256r1` etc.); microsoft =
`follows_client` (P-256). Without any of those groups the HRR stays
`inconclusive`. Multi-IP: worst address wins.
Plain domain scans never touch port 25.

Every `--mx` run also prints "Mail Transport Security (MTA-STS / DANE)" (JSON
`mail_security`): MTA-STS TXT + policy (strict-TLS HTTPS fetch, no redirects,
only HTTP 200 else `http_status_<code>`, SSRF-checked, 64 KiB, 15 s), `mode`/`mx`/`max_age`, MX coverage (`*.` = one
label; enforce = errors, testing or invalid TXT/policy = warnings) and port-25 cert validity;
TLS-RPT `rua` (not mailto:/https: = `unsupported_rua_uri`); per-MX DANE: TLSA `_25._tcp.<mx>`, RRset + address DNSSEC,
(`--port N`: TLSA `_N._tcp.<mx>`, MTA-STS cert check skipped = warning
`mx_certificates_not_checked: port N`; port-25 DANE/MTA-STS need port 25),
DANE-EE(3) match vs leaf (names/dates ignored); DANE-TA(2) needs the anchor
in the chain (or a full `2 0 0`/`2 1 0` anchor that signed the top cert sent),
verified signatures up to it and a leaf naming the MX or the domain (`failure`:
no_match/chain_not_verified/name_mismatch/anchor_not_presented); status
`anchor_not_presented` = digest of an unsent anchor, UNVERIFIED not a
mismatch; PKIX 0/1, unknown params or wrong digest length (SHA-256 != 32 B,
SHA-512 != 64 B) = unusable/ignored (all unusable => `no_usable_records`). `mx_dnssec`:
MX RRset not secure => `mx_insecure`/`mx_bogus`/`mx_indeterminate` (DANE n/a);
MX host A/AAAA not secure => `address_insecure` (DANE n/a, TLSA unchecked, not a
mismatch)/`address_bogus`/`address_indeterminate`.
CSV/HTML/XML MX exports include MTA-STS/TLS-RPT/DANE tables.
Matching needs the cert phase (default scan or `--show-certificates`; `-p`
alone = `certificate_unavailable`). System resolver stripping DNSSEC =
`indeterminate`: use `--resolvers 1.1.1.1`.

## Output

- **Terminal:** the default. `-q` prints only requested reports (compliance/policy
  output, report files): no progress and no scan results, so `-q` alone prints nothing.
  `--color 0` / `NO_COLOR` turn colour off.
  Control characters in certificate subjects/issuers/SANs and client CA
  names appear as hex pairs (`\1B` = ESC) in every format, as OpenSSL prints them.
  AIA/OCSP/CRL URLs with control characters appear percent-encoded (`%1B`), as fetched.
- **Files:** `--json FILE` (`--json-pretty`), `--json-multi-ip FILE`, `--csv`,
  `--html`, `--xml`, `--sarif`, `--junit`, or `-o BASENAME` for all formats.
  `--client-hello`/`--server-hello` add the raw hellos to JSON only (refused
  without `--json`/`--json-multi-ip`/`-o`; captured even with `-p`).
  An existing report file stops the run before scanning (exit 1) unless
  `--overwrite` (or `--append` for CSV): use fresh paths. Two reports on one
  file, a directory, or a missing parent directory also stop it up front.
  `--json-multi-ip` works without `--test-all-ips` (all addresses are scanned by
  default), is refused with `--first-ip-only`/`--ip`, and is only written when
  the host resolves to several addresses (otherwise a `scan.export.skipped` warning).
  Its `aggregated.grade` is `[grade, score]` of the weakest address, `null`
  when no rating was computed (`-p` alone, `--disable-rating`).
- **Multi-IP in terminal/CSV/HTML:** "Scanned Addresses" (grade/error per address) and
  "Address Inconsistencies" sections; XML `<inconsistencies>`. The protocol
  rows above them are the aggregate: a protocol only some addresses offer
  reads "Not supported" there and is named in the inconsistencies (severity
  by the weak address's SSL Labs cap: SSLv2 critical, SSLv3 high, TLS 1.0/1.1
  medium, missing TLS 1.2/1.3 low; cipher differences by the weakest suite
  only some offer, grade differences by the worst grade).
- **Which protocol?** `starttls_protocol` (JSON/XML, SARIF run properties,
  JUnit suite properties, CSV `STARTTLS` column, terminal `STARTTLS:`) is the
  `-t` name the scan negotiated (`rdp` also for port 3389); absent = direct TLS.
- **Which address?** `--json` has `scanned_ip` (and findings' `affected_ip`)
  only for single-address scans (`--ip`, `--first-ip-only`, one A/AAAA); a
  multi-IP aggregate lists `scanned_ips` and leaves `affected_ip` null.
  Findings' `evidence.port`/`sni` (and `affected_ip`, same rule) are filled in `--json`,
  `--sarif`, the `--mx`/mass/`--scan-all-ips` collections and the API results alike; per-address results
  (`scanned_ips[].results`) carry their own `affected_ip`.
- **Ciphers and rating in files:** XML (`<ciphers>`), CSV and HTML (Cipher
  Suites + Cipher Order tables) list every accepted suite per protocol; all
  formats carry the rating warnings that explain a capped grade.
- **Cipher order (`-P`):** probes offer ChaCha20 last, so a server with
  ChaCha20 priority (github.com) reads "Server enforces cipher order", as in
  SSL Labs. Suites of each authentication type (RSA, ECDSA) are ordered on
  their own, so a dual-certificate server is not misread. "Cipher order: undetermined" (JSON `cipher_order: undetermined`,
  HTML/CSV `Undetermined`) means the probes disagreed, failed or got an unoffered suite: do not report
  it as client preference.
- **PQC data in files:** key-exchange groups and PQC readiness are in JSON and
  XML (`<key_exchange_groups>`, `<pqc_readiness>`, same field names as JSON).
  HTML and CSV show them as tables (groups, readiness, recommendations,
  migration roadmap, ClientHello probes, ML-DSA projection, DNSSEC, sibling hosts); CSV uses one
  `=== TITLE ===` section per table. Unmeasured sections are omitted.
  The roadmap (`pqc_readiness.migration_roadmap`, terminal "PQC migration
  roadmap") is generic advice derived from the scan: a "Measure key exchange
  group support" or "Confirm TLS 1.3 support" step means the data was not
  measured, not that the server lacks it.
- **JARM zeros are answers:** a probe the server refuses (alert/close/reset)
  is zeros in the hash, like jarm.py (TLS 1.3-only: 8 of 10). Only
  `jarm_fingerprint.failed_probes` (connect/send failure, timeout, a reset a
  throttling backend kept after the pacer's retries) means a partial
  fingerprint.
- **Certificate issues in files:** CSV/HTML have "Certificate Issues" and
  "Platform Trust" tables, XML `<certificate><validation>` (JSON field names);
  the terminal's `[CRITICAL] ... self-signed` lines are there too.
- **Fingerprints and TLS details in files:** JA3/JA3S/JARM, ALPN, intolerance,
  signature algorithms and client CAs are tables in HTML/CSV and JSON-named
  sections in XML, which also has `<http_headers>` (grade, issues) and
  `<client_simulations>`.
- **Protocol rows:** `preferred` marks the highest supported version (none
  when a higher one is inconclusive or was not probed, e.g. a protocol
  filter); `ciphers_count` is that protocol's enumerated suite count (0 when
  ciphers were not enumerated). CSV protocol rows and the HTML protocol
  table add heartbeat/secure renegotiation/session caching/tickets with the
  terminal's labels.
- **JSON schema:** `cipherrun schema` prints it (`docs/scan-results.schema.json`).
  It describes one scan result. `--mx` and mass scans (`--file`, `--asn`,
  `--cidr`) write an envelope (`scan_type` `mx_records` / `mass_scan`) instead;
  validate each `results[].scan_results` (MX) or `results[].results` (mass)
  against the schema, not the whole file.
- **Diagnostics:** logs go to stderr and are kept apart from the report on stdout.
  Every failure (exit 1) prints `Error: <reason>` on stderr (config parse errors
  with line/column, DB connect failures, unreadable files); secrets in it are
  `***` (URL credentials, password/token/api_key/webhook values). With
  `CIPHERRUN_LOG_FORMAT=json` only the JSON failure event is printed, with
  `error_code` and the same redacted reason in its `error` field (text logs keep
  that field in `--logfile` and OTLP, and drop it only on stderr); a flag rejected
  before logging starts is one such `cli.failed` event too. The failure
  event is WARN for the caller's own mistakes (`invalid_input`,
  `configuration_error`: bad flags, refused targets) and ERROR otherwise; any
  value other than `json`/`text` keeps text logs with a `logging.format.unknown` warning.
  Dependencies (opentelemetry, hyper, rustls, ...) log only warnings and errors by
  default (`hickory_net` errors only below `-vv`: its DNSSEC warnings dump whole
  DNS responses; `RUST_LOG=hickory_net=warn` shows them); use `-v` for more detail (`-vv` = trace everywhere, or `RUST_LOG`; an
  invalid directive is skipped with a `logging.filter.directive_ignored` warning). An `--features otel` build exports spans only when
  `OTEL_EXPORTER_OTLP_ENDPOINT` (or `OTEL_TRACES_EXPORTER=otlp`) is set; an
  unreachable collector is one `telemetry.export.failed` WARN, not an error.

Exit codes:

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Operational failure, partial scan failure or usage error (also: a channel failed `--test-alert`; `pqc` with nothing selected) |
| 2 | Confirmed finding at the `--fail-on` threshold (`pqc`: any quantum-vulnerable finding) |
| 3 | Policy or compliance failure (`--policy … --enforce`, `--compliance`) |
| 4 | Drift (`cipherrun diff A B`, `--baseline`) |

Precedence when several apply: 1, then 3, then 2, then 4. A mass/`--scan-all-ips`
run with one failed target and a `--fail-on` finding elsewhere exits 1 (as a
single target does); read the report for the finding, not the exit code. A
default multi-IP scan where one address fails (e.g. `localhost` with `::1`
refused) also exits 1, even with `--compliance` failing (3) on the others;
the mass summary marks such a target `Incomplete` / `Unscanned: <ip>`.
A phase that could not complete (`scan_warnings`: `<phase> could not complete`)
exits 1 as well, except the default scan's implicit HTTP header request
(non-HTTP service, no browser-compatible group): that one only exits 1 under
`--headers`/`--assume-http`/`--hsts-preload`. A server that went down
mid-scan fails the protocol (`-p` too), ALPN, client simulation, client CA, intolerance and vulnerability phases
(`the target stopped answering during the scan`, exit 1) instead of leaving
silent inconclusives (the cipher, fingerprint, client simulation, intolerance and ALPN phases recheck between probes too; JARM no longer yields an all-zero hash for a gone target); `-U` (and selected checks such as `-H --robot`) rechecks after two inconclusive tests and stops the
rest of a gone target's tests (WARN `target.liveness.aborted`; they read
status `not_executed` with `Not run: ...`, still `inconclusive: true`; the summary says `N checks performed, M not executed` and the `--mx`/mass `Vulns:` cell counts potential, inconclusive and not-run checks apart; a multi-IP/`--mx` backend whose vulnerability phase did not run makes the merged checks inconclusive, never the other backend's clean verdict; a test that ran and failed is `inconclusive` `Test error: ...`; checks turned off by `--no-*` are not listed) (a blocked backend gets no recheck and is never
reported as stopped answering). After a phase finds the target gone, every later phase is
skipped and listed as failed (`Not run: the target stopped answering during the scan`); refusals the backend never answered after are then not reported as throttling ("...the target then stopped answering: the target going down, not throttling, may explain them"), and cipher gaps say the target stopped answering instead of advising `--sleep`. Reports are still written when a scan gathered nothing but failed phases. A backend whose block turned
probes away mid-scan is the failed phase `Probes while the server blocked this
client` (exit 1, API `incomplete: true`); rerun later.

## Subcommands

| Command | What it does |
|---|---|
| `cipherrun diff old.json new.json [--json]` | Compares two scans (protocols, ciphers, findings, rating, leaf fingerprint, and certificate validation/chain/revocation/trust changes even with the same leaf, and per multi-IP address and per other key type chain (`RSA`, `<address> RSA`) in `endpoint_certificate_changes` when one backend's or key type's certificate changed on its own (a representative chain that only moved to another served chain is `representative_chain_switched`, not drift) or another key type's chain was added or removed (`current_fingerprint` null; `--compare`/`--changes` report it too: `scan_2_cert` null, "RSA certificate chain no longer served") and in `endpoint_changes` when an address both scans reached changed protocols, suites or grade, which the worst-case aggregate can mask; two `--mx` JSON results compare per MX host, plus added/removed MX hosts, MX priorities and MTA-STS/TLS-RPT/DANE/MX DNSSEC changes, also via `--mx <domain> --baseline mx.json`); a section only one scan measured (an `Unverified` grade is an unassessed rating), an inconclusive protocol, a cipher list with failed probes, a finding one scan left inconclusive or potential (`findings.<id>`) or a revocation status one scan did not settle (NotChecked without `--phone-out`, Unknown, Error) is listed in `not_compared`, not reported as drift |
| `cipherrun remediate scan.json --format nginx\|apache\|haproxy\|envoy\|caddy` | Prints protocol/cipher hardening snippets; header lists each confirmed finding with its fix (e.g. library upgrade), which the snippet alone does not apply; never changes a running service |
| `cipherrun schema [-o file] [--overwrite]` | Exports the JSON schema (an existing file needs `--overwrite`) |
| `cipherrun pqc --ssh/--vpn/--code` | Offline PQC audit of config files and source code |
| `cipherrun pqc --ssh-host HOST` | Live SSH key-exchange PQC probe (port 22, KEXINIT only) |

Other modes are `--serve` (REST API), `--worker`, `--monitor`, `--ct-logs`, and
database history (`--db-config`, `--store`, `--history`, ...). See `--help`.
`--serve` needs `--api-config <FILE>` (create one with `--api-config-example <FILE>`, which
writes an Admin bootstrap token file); without it the server refuses to start (exit 1).
`compose.production.yml` runs as `CIPHERRUN_UID:CIPHERRUN_GID` (set them to the
owner of the 0600 `api.toml`, else uid 65532 gets `Permission denied`); the image
has no Docker HEALTHCHECK, probe `GET /health`.
API, database and monitor TOML files reject unknown keys/sections (error names
file and key), like `--policy`, whose errors name the file (line/column for
YAML syntax, field path and the `extends` parent that sets it otherwise).
Compliance packs are always the built-in ones (a `data/compliance/` in the
working directory is ignored).
mTLS: a `--pk` that does not match `--certs` (or the `--mtls` PEM) is an error
before scanning.
`--db-config-example`/`--api-config-example` never replace an existing file.
PostgreSQL `password` in the DB config is optional: omit it and set `PGPASSWORD`
or a pgpass file (`PGPASSFILE`, default `~/.pgpass`); a password in the file
logs WARN `database.config.password_in_connection_string`.
`--ct-index <log ID>=N` takes the base64 log ID printed as each entry's source
(it ends in `=`, so e.g. `yzj3...WOc==5`); an ID that names no usable log is an error.
CT entries keep dNSName SANs in `subject_an` and iPAddress SANs in
`ip_addresses` (IP-address certificates have no CN); `ct_discovery_suffixes`
entries that are IP addresses admit exactly those iPAddress SANs.
`--ct-logs --ct-monitor-config` checks discovered names like `--monitor` and
takes its flags (`-4`/`-6`, `--resolvers`, `--allow-private`, `--allow-cidr`,
`--add-ca`, `--phone-out`); plain `--ct-logs` rejects them. Private CT names
(`*.internal`, `*.local`) are skipped without `--allow-private`/`--allow-cidr`.
`--compare`/`--changes` on stored scans skip a protocol that was inconclusive
in either scan and a cipher list with failed probes, like `diff` (no
`not_compared` list there; a debug event `database.history.protocols_not_compared`).
A stored finding is reported resolved/new only when both scans settled that
check, so storing a default scan (no vuln checks) after `-U` is not "resolved".
`--trends` vulnerability counts skip scans that ran no vuln check (default
baseline); with none in the window it says so instead of "Mean count: 0".
`--trends --json` keys: `rating_trend` (null if no scan was rated),
`vulnerability_trend`, `protocol_trend`, `cipher_strength_trend`, and `no_data`
(section -> reason); only an empty window fails.
`--dashboard` `latest_grade`/`latest_score` = newest RATED scan
(`latest_rated_scan_id`, `latest_rated_at`), not the newest scan; an
`Unverified` scan is unrated in `--trends` and `--dashboard` (no 0 point).
A stored scan without a rating (`-p`, `--disable-rating`) or certificate is not
"Rating removed"/"Certificate removed" there; those sections are skipped.
They compare stored revocation: Good->Revoked = Critical "Certificate revoked"
(`revocation_changed` in `--compare`); Unknown/Error/not checked are skipped.
Stored multi-IP/`--mx` scans keep every endpoint's chain (`scan_certificates.endpoint`,
NULL = representative chain/older rows): the inventory lists each certificate once
with its `endpoints`; `--compare` `certificate_diff.endpoint_changes` and
`--changes` "... on <endpoint>" report a backend whose leaf changed on its own.
Multi-IP scans also store each address's protocols/suites/`overall` grade
(`endpoint` column; NULL = aggregate): `--compare` `endpoint_changes` and
`--changes` "... on <address>" follow the `diff` rule (both scans reached it,
lockstep changes once in the aggregate); pre-migration scans compare no address.
An address enumerated with no suite accepted (`protocols.ciphers_enumerated`) lists
every suite it dropped; a not-enumerated one is not compared.
Stored `--mx` scans keep the same rows per MX host (`<host>`, and `<host> (<ip>)`
for each address of a multi-IP host, the certificate endpoint labels).
Other key types' chains are stored as `RSA`, `<ip> RSA`, `<host> RSA`,
`<host> (<ip>) RSA` (findings keep `RSA certificate: ` / `MX <host> RSA certificate: `).
`--history`/`--changes`/`--trends`/`--dashboard` accept `localhost`/`.local`/
`.internal` targets (stored with `--allow-private`); they only read the DB.
Non-scan modes (subcommands, `--serve`, `--worker`, `--monitor`,
`--test-alert`, `--ct-logs`, analytics, `--db-init`/`--cleanup-days`/`--history`,
and the exit-early `--show-ciphers`/`--list-compliance`/`--local`/`--*-config-example`)
reject any global flag they do not act on, naming it and listing what they
accept (e.g. `--sni-name ... pqc --ssh-host` is an error). Flags of an
inactive mode are errors too: `--db-config` without `--store`/a DB action/
analytics/`--serve`/`--worker`, `--history-limit` without `--history`,
`--api-*`, `--monitor-*`, `--ct-poll-interval`/`--ct-batch-size` without their
mode, `--compliance-format`/`--severity` without `--compliance`,
`--policy-format`/`--enforce` without `--policy`, and retry tuning flags
with `--no-retry`. `--mx`/`-f`/`--asn`/`--cidr`/`--scan-all-ips` print
summaries only and reject `--wide`, `--hints`, `--show-times`, `--iana-names`,
`--show-cipher-ids`, `--colorblind`, `--show-certificates`, `--warnings` and
`--export-hello`. `--random-sni`/`--reverse-ptr-sni` need an IP-address
target (error with a hostname, `--mx` or `--sni-name`); an unusable PTR name
is logged as WARN `scanner.sni.reverse_ptr_unavailable` with the reason. `--append` needs
`--csv`; `--outprefix`/`--overwrite` need an output file;
`--user-agent`/`--basicauth`/`--reqheader` need `--headers`, a vulnerability
check or a default scan, `--sneaky` needs the header check.
`-e`/`-E`/`-s`/`-F`/`-S`/`-P` are refused with `--no-ciphersuites` or
`--profile safe`, which turn cipher suite enumeration off.
`--ja3-db`/`--ja3s-db`/`--jarm-db` are refused when that fingerprint is not
computed (`--ja3=false`, or a focused scan such as `-p` without `--ja3=true`).
The db config's `[retention] max_age_days` deletes older scans every time the
database is opened and hourly under `--serve` (`0` keeps them forever).
`--monitor` without any domain (`--monitor-domain`, or a `--monitor-domains` file with an entry) exits 1 instead of idling.
`--monitor` honours `-4`/`-6`, `--resolvers`, `--allow-private`/`--allow-cidr`
`--add-ca` and `--phone-out` like a scan, including `localhost`/`.local`/`.internal` names in
`--monitor-domain(s)`; any other scan flag with `--monitor` (`--proxy`,
`--sni-name`, `-t`, timeouts, ...) is a validation error, not silently ignored. It checks
every resolved address with a per-address baseline (no change flapping behind
load balancers/CDNs); expiry alerts use the earliest-expiring address, and a
scan failure "from N of M addresses" means only those backends failed. A
`validation_failure` alert means clients would reject an address's chain
(untrusted/self-signed, wrong name, weak signature/key, bad EKU, ...; AIA
completion first; leaf expiry stays an expiry alert; revoked leaf only with `--phone-out`, which `--monitor` accepts);
`[monitor.thresholds] on_validation_failure = false` disables it.
Monitor email: `smtp_port = 465` is implicit TLS, other ports need STARTTLS
(`use_tls`, default true); `use_tls = false` (plaintext) is a config error
unless `smtp_server` is loopback. `username`/`password` are optional (no
username = no SMTP AUTH, for a local relay without AUTH). Alert dedup is per
channel: a channel that failed gets the alert on the next scan, others stay quiet.
Cleared scan/validation/expiry alerts send a resolved notification (PagerDuty
`resolve` with the same `dedup_key`, webhook `"status": "resolved"`) per
channel `send_resolved` (Alertmanager defaults: PagerDuty/Teams/webhook on,
Slack/email off); only after a check that reached every address.
`--test-alert` shows each failed channel's reason (HTTP status, connect/timeout,
SMTP reply) without URLs or response bodies; channels with `send_resolved` also get the
test's resolve, so PagerDuty keeps no open test incident.
API `worker_allowed_cidrs` admits private targets inside it whether given as a
name or an IP literal (`10.20.1.5:443`); everything else private is a 400.
`POST /scan` also resolves hostnames against the API node's scope (400, like a
literal); with separate workers each checks its own scope again at connect time.
Queued API scans retry transient target failures (timeout, refused, handshake,
SERVFAIL) up to 3 times, waiting ~10 s then ~20 s (status stays `queued` with
`retry_at`, also in the WebSocket `retrying` message); NXDOMAIN and invalid/out-of-scope targets fail at once.
A `completed` API job can still be partial: check `incomplete` (status, WS
`completed` message, webhook) and its `failed_phases`/`failed_endpoints`; the
CLI exits 1 for the same scan. Result JSON has the scan's own `failed_phases`.
The compliance and policy-evaluate responses carry the same `incomplete` fields:
a `pass`/`compliant: true` there with `incomplete: true` judged a partial scan.
A private address outside the scope is refused with "it is outside the server's
worker_allowed_cidrs" (API clients cannot pass `--allow-*`). `--worker` stores
its finished scans in scan history like `--serve`, so `/history`,
`/certificates` and top domains include worker scans; `/stats` scan counts
come from the job store (worker scans included, jobs within
`job_retention_seconds`), while `/metrics` counters are per process.
`eta_seconds` is absent until a scan has a real estimate (and once it passes).
A failed name lookup (system DNS or `--resolvers`) prints `DNS resolution failed
for <host>: no such name ...` (NXDOMAIN/NODATA) or `... failed or did not answer`.
API `test_http_headers` is a 400 with `starttls_protocol` or a port-3389
target (no HTTPS there); `full_scan`/compliance skip headers on those targets.
API scan webhooks need `webhook_signing_secret_file` (else `POST /scan` with
`webhook_url` is a 503) and refuse private and loopback URLs; `allow_loopback_webhooks:
true` in the API config admits loopback IP literals for local testing only.
API JSON bodies with unknown fields still succeed but carry `Warning: 299`
headers and a `warnings` array; add `?fieldValidation=Strict` to get a 400
instead (`Ignore` silences them). Check `warnings` before trusting that an
option took effect. Every API error, including a bad query/path parameter,
malformed/oversized/untyped/ill-typed body, non-upgrade WebSocket request,
unknown path or unsupported method, is `ApiErrorResponse` JSON; branch on its
`error` code (`INVALID_QUERY`, `INVALID_PATH`, `MALFORMED_JSON`,
`PAYLOAD_TOO_LARGE`, `UNSUPPORTED_MEDIA_TYPE`, `INVALID_BODY`,
`INVALID_WEBSOCKET_UPGRADE`, `NOT_FOUND`, `METHOD_NOT_ALLOWED`).
API `/metrics` needs an Admin key (others get 403); 401s carry
`WWW-Authenticate: Bearer`. A client address (IPv4, IPv6 /64, after
`trusted_proxy_cidrs`) with `auth_failure_limit` 401s (default 10) in
`auth_failure_window_seconds` (300) gets 429 on every request, valid key
included, for one window; tests hammering bad keys from one address hit it. `worker_allowed_cidrs` also scopes
`/compliance` and `/policies/{id}/evaluate`; a refused target is a 400.
When their scan cannot reach the target they answer as a gateway: 502
`TARGET_DNS_FAILED`/`TARGET_UNREACHABLE`/`TARGET_HANDSHAKE_FAILED`, 504
`TARGET_TIMEOUT`; a 500 `INTERNAL_ERROR` there is a CipherRun fault, not the
target. Queued scans report the same failure as text in the job's `error`.
A request that outlives `request_timeout_seconds` gets 503 `TIMEOUT` with
`Retry-After: 30`, not 408 (RFC 9110 §15.5.9: 408 is a slow client); other 503s
have no `Retry-After`. A 429's `Retry-After` is the time until the rate-limit
window ends or the address block lifts. Any answer sent before the request
body was read (413, 401/403, 429, 415, a bad query) closes the connection
(`Connection: close`).
Queued scans are capped at `max_scan_duration_seconds` (default 3600): a
longer attempt fails with `Operation timed out after ...` and is retried. On
SIGTERM, running scans get `shutdown_grace_seconds` (default 25) and are then
cancelled and put back in the queue (attempt not spent), so a job that flips
from running back to queued was interrupted, not failed. Open HTTP requests
get the same grace, then are closed (`api_server.drain.timeout`).
API policy IDs are per tenant (two tenants can both own `pci`); admins add
`?tenant=<id>` (`?tenant=` = tenant-less) to reach another tenant's policies.
An API policy's `extends` names another policy ID of the same namespace
(no paths; 400 otherwise), resolved at create/update and at each evaluation;
a missing parent makes evaluate answer 409.
Policy evaluate also scans what the policy's sections need (ciphers,
certificates, vulns; full scan for rating/compliance) whatever `options` say.
A section whose input was never collected (`--policy --no-ciphersuites`) is
one `<section>.not_evaluated` violation with its `action`, not a pass and not
"could not be enumerated ... --sleep" (that one means enumeration ran and failed).
`GET /scan/{id}/results` of an unfinished scan and `DELETE /scan/{id}` of a
finished one are 409 (`SCAN_NOT_COMPLETED`/`SCAN_FAILED`/`SCAN_CANCELLED`,
`SCAN_ALREADY_FINISHED`), never retried by the SDKs.

## Reading results correctly (gotchas)

- **ECH.** `--ech` has its own verdict (`ech.status`): `accepted`,
  `accepted_after_retry` (stale DNS config; the server's `retry_configs`
  worked), `rejected`, `not_published` (no `ech` in the HTTPS record, e.g.
  cloudflare.com, github.com) or `inconclusive` (`error_code`). The TLS 1.3 row
  no longer changes with `--ech`. Accepted live: crypto.cloudflare.com, defo.ie.
  The HTTPS record is looked up for `--sni-name` when given, so
  `<IP> --sni-name crypto.cloudflare.com --ech` works, and through
  `--resolvers` when given. Off port 443 it reads `_<port>._https.<host>`
  (RFC 9460), so `host:8443 --ech` is usually `not_published`, as in a browser.
  AliasMode records are followed (8 hops max); `ech` comes from the
  lowest-priority ServiceMode record.

- **Delegated credentials (RFC 9345).** Every certificate-phase scan does one
  extra TLS 1.3 handshake offering them; `delegated_credential.status` is
  `not_offered` (normal: no public server found serving them, Dec 2026),
  `verified`, `invalid` (`issues` say why), `unverified` (scheme the verifier
  lacks, e.g. ed25519) or `inconclusive` (`error_code`). It does not affect
  the grade.

- Category scores are the SSL Labs Rating Guide tables: protocol (best+worst)/2, key exchange = weakest of leaf key / DH params / accepted groups (RSA-equivalent; RSA 2048 and P-256/X25519 = 90; unmeasured sizes cannot lower it), cipher (strongest+weakest)/2 (3DES = 168 bits = 80); 30/30/40, A >= 80.
- **Grades.** The grade follows SSL Labs' published rules and caps (score ≥ 80
  is A; A- only comes from a cap/warning, never from the score): 3DES with
  TLS 1.1+ gives C, no TLS 1.3 caps at A-, so does no RFC 5746 secure renegotiation, TLS 1.0/1.1 at B, SSL 3.0 at C (B if its complete suite list has no CBC suite: no POODLE) (each
  cap is named in the rating warnings; an inconclusive TLS 1.3 probe only warns
  and withholds A+; multi-IP: a legacy protocol on any address counts for the
  grade even though the protocol row needs every address, and every distinct
  served certificate chain is graded, worst wins; each address is also graded
  alone and the worst address grade wins), RC4-only gives F, any non-NULL/EXPORT suite under 112 bits (single DES) gives F, NULL/EXPORT gives F, anonymous (`*_anon_*`) suites give F, so does a Debian weak leaf key (RSA only: Debian openssl-blacklist 512-4096 bits, embedded; `debian_weak_key` is null for non-RSA keys, not "clean") (SSLv2/NULL/EXPORT/anon F still yields to T/M for an untrusted/mismatched cert, its warning then reads "grade F if certificate issues are ignored", and under T/M/certificate-less Unverified every F reason and "grade capped at X" warning ends with "if certificate issues are ignored"; every F reason and cap is listed), SSL 3.0 as best protocol
  gives F, no forward secrecy or no AEAD suite caps at B (only on complete lists). A confirmed Heartbleed,
  CCS injection, Ticketbleed, ROBOT, DROWN, POODLE TLS, CVE-2016-2107, Zombie/
  Sleeping POODLE, GOLDENDOODLE, 0-length padding oracle or insecure renegotiation
  gives F; CRIME caps at C; Logjam = export DHE or a group < 1024 (Critical, F)
  or a common prime <= 1024 bits (High, B); a 1024-2047-bit group of its own is
  NOT Logjam ("Not vulnerable", testssl.sh/SSL Labs) but weak DH: the default scan
  measures the DH group itself when a DHE suite is accepted (JSON `dh_group`;
  `-J`/`-U` alone fill it from the Logjam probe's weak group, so the finding stays;
  < 1024 F, < 2048 B, SARIF/`--fail-on` `CR-TLS-WEAK-DH-001` critical/medium,
  compliance `DhGroupSize` >= 2048 in PCI/NIST-3.3.1/HIPAA/SP131A/MOZ-INT-11;
  unmeasured = warning only, no double cap with a confirmed Logjam). POODLE (SSL 3.0), RC4,
  SWEET32, NULL, FREAK, BEAST and TLS_FALLBACK_SCSV add nothing beyond their
  protocol/cipher rule. A certificate key below 2048 bits caps at B (below 1024: F), leaf or intermediate;
  leaf RSA exponent 1 gives F (Critical `InsecureRsaExponent` issue);
  a SHA-1/MD5-signed leaf or intermediate grades T (MD2/MD4/MD5 also adds an F cap, so `--no-check-certificate` grades it F, not A). Chains are checked along the
  path clients build: out-of-order or extra certificates are only a Low `ChainOrder`
  issue, and a final cross-signed copy of a stored root is not checked for expiry/SHA-1. CA name constraints (DNS/IP only) are applied to the leaf's SANs by their DER type (a dNSName spelling an IP is still DNS): a violation is a Critical `UntrustedCA` (T), as is an intermediate whose EKU lacks serverAuth/any; a leaf whose EKU lacks serverAuth is a High `MissingExtension` and grades T too. Several sent copies of an intermediate (cross-signed, expired beside renewed, SHA-1 beside SHA-256) are each tried as Chrome does: the first valid path is judged, chosen with the trust store and `--add-ca` roots (grade, compliance, `--policy` and client simulations judge that same path). So are an unrecognized critical extension on the leaf/an intermediate (RFC 5280 §4.2, BoringSSL's handled set) and an exceeded pathLenConstraint. Hostname matching is browser-style: SAN only, never the CN (a SAN-less cert is a Critical `HostnameMismatch`), one-label wildcards, none over an ICANN public suffix (`*.co.uk`); DANE-TA keeps RFC 7672's CN fallback. An untrusted chain that does not reach a trusted root is completed through AIA caIssuers downloads (HTTP, SSRF-guarded, no `--phone-out` needed; an anchored chain failing a CA constraint downloads nothing): then trusted, Medium `ChainIncomplete`, grade capped at B like SSL Labs (badssl incomplete-chain = B, not T; offline/blocked HTTP = T). A publicly trusted leaf valid longer than the CA/B limit for its notBefore date (398 days from 2020-09-01, 200 from 2026-03-15, 100 from 2027-03-15, 47 from 2029-03-15; older certs judged by the 825-day/39/60-month limit of their issuance date) is a High `ValidityTooLong` issue (Chrome rejects it; grade unchanged, `--add-ca` roots exempt). A Must-Staple leaf served without a staple (TLS 1.2 probe, or the OpenSSL SCT handshake on TLS 1.3-only servers, which also feeds stapling detection there; runs without `--ocsp`) is a High `MustStapleNotStapled` issue (Firefox hard-fails), as is one served with a staple that fails verification; probe failure = no verdict. Staples are verified like fetched OCSP (issuer/delegated signature, leaf CertID, freshness): `stapled_response_valid` true/false, `null` when no issuer was sent; a verified staple sets the revocation status without `--phone-out` (method `OCSPStapling`; stapled revoked = F). Without `--phone-out` and without such a staple, OCSP/CRL are not looked up (testssl.sh semantics; SSL Labs always looks): revocation is `NotChecked` ("Revocation not checked: OCSP/CRL lookups need --phone-out", terminal "Note:" line) and the rating carries a "Revocation not checked ... a revoked certificate would grade F" warning (it does not withhold A+), so revoked.badssl.com grades F only with `--phone-out`; never read a grade without it as "not revoked". A leaf naming no OCSP responder and no CRL (private CAs) is `Unknown` ("No revocation checking method available", terminal Note) either way, with no rating warning. `--phone-out` (like `--add-ca`) is refused when the scan has no certificate phase (`-p` alone). "Cert Transparency" counts SCTs from the certificate, the TLS `signed_certificate_timestamp` extension and the stapled OCSP response (same TLS 1.2 probe; TLS 1.3-only servers get an OpenSSL handshake that reads them from the encrypted Certificate message; per-channel counts, log IDs and log operator/description (bundled Google list; unknown logs keep the base64 ID) in JSON `certificate_chain.sct_delivery`, "SCT Logs" line in the terminal); only if both probes fail are the last two not checked (`null`), so "No (TLS extension and OCSP not checked)" is not a confirmed absence. OCSP error/unknown falls back to the CRL (method shows which answered). Cipher strength is effective: 3DES/IDEA/RC2 (64-bit block) and
  RC4 are `LOW`, not `MEDIUM`, despite 128/168-bit nominal keys. "Unverified" means the certificate or cipher suites could not be
  retrieved. A+ is an A with no warnings plus HSTS with `max-age` >= 180 days,
  as in SSL Labs; targets without an HTTP response (STARTTLS, RDP, `--mx`, or a
  failed header fetch) top out at A.
- **Dual-certificate servers**: each other key type's chain (RSA/ECDSA/EdDSA,
  one OpenSSL handshake per type offering only its sigalgs/suites, retried
  over TLS 1.2 alone when TLS 1.3 is refused) is in JSON
  `additional_certificate_chains` (`key_type` + certificate_chain fields), the
  terminal ("Certificate Analysis (RSA certificate, also served)") and HTML/CSV
  "Additional Certificates". The grade is the best over the chains, as SSL
  Labs grades (a worse chain is only a "The RSA certificate ... grades T" note);
  findings/compliance/policy still judge each, prefixed `RSA certificate: `; DB
  endpoint = key type (`RSA`; `<address> RSA` per multi-IP address, since
  backends can serve different RSA chains; `<host> RSA` / `<host> (<ip>) RSA`
  per `--mx` host). Do not read `certificate_chain` alone
  as everything the server serves. A failed key-type probe (or a chain that
  does not parse) is a warning plus
  `unprobed_certificate_key_types` (stored per endpoint label): that chain is
  unknown, and diff/`--compare`/`--changes` do not call it added or removed.
- **Client simulation uses rustls**, which cannot send CBC, static-RSA, DHE or
  FFDHE offers. When the server refuses the rustls subset and the client also
  offers such suites, the client's captured ClientHello is replayed (target SNI)
  and the server's answer is the result: an alert/close is a definitive failure
  (DHE-only servers fail every current browser, as in SSL Labs), a ServerHello
  gives protocol, cipher, `key_exchange` (`DH 1024`) and certificate, with the
  profile's DH/RSA/ECDSA/SHA-2 limits applied. TLS 1.0-only profiles (IE 8,
  Java 7u25; only in the full client list) are always replayed, as are
  clients sharing no suite/group with rustls (Safari 5-8, CBC only); rustls
  never substitutes its own suites, groups or versions. Only a replay
  transport error (or no capture) leaves it `inconclusive` (`?`,
  "Inconclusive" in CSV/HTML, `inconclusive: true` in JSON).
  Each client offers its captured ALPN list, so `alpn` (JSON), the CSV/HTML
  `ALPN` column and `/ ALPN h2` (terminal) show what the server picked; `null`
  means no ALPN agreed or the client offers none (Java, OpenSSL, mail clients).
  Each client also offers its captured signature_algorithms list (browsers:
  no Ed25519), so a server key the real client cannot verify fails it. A
  handshake refused after the ServerHello is a failure and is not replayed.
  `-c` simulates the newest Chrome (Chromium 137), Firefox, Safari, Edge and
  Android (15) profiles; PQ-capable ones offer X25519MLKEM768 first, so
  `key_exchange` is `ECDH X25519MLKEM768` on PQ servers (Cloudflare, Google).
  STARTTLS scans and `--mx` simulate the service's clients instead (testssl.sh
  rule: profiles whose service is `-t`'s or ANY: Thunderbird/Apple Mail for
  smtp/imap/pop3, Java/OpenSSL/Android/Go/LibreSSL for every protocol).
  Each profile's server-key and signature limits are applied after the
  handshake (`minRsaBits`/`maxRsaBits`/`minEcdsaBits` on the leaf key,
  `requiresSha2` on the verified path): a client outside them is failed with
  "Client rejects the server certificate..." and keeps `certificate_type`, as
  SSL Labs fails it. DH limits (`minDhBits`/`maxDhBits`) apply to DHE agreed
  by a replayed ClientHello: "Client rejects the server's 1024-bit DH group".
- **`--proxy` with `--sni-name`.** The TLS probes CONNECT to the scanned IP;
  the HTTP header request does too and sends the override as SNI and `Host`
  inside the tunnel (HTTP/1.1, response head only), so HSTS/A+ is read from the
  same vhost.
- **Many `-U` inconclusives on a small device?** `-U`/`--full` run up to 5
  vulnerability tests at once (`--max-concurrent-vuln-tests`, sslyze's
  default); a server that serves one connection at a time can still time some
  out. A slow one (seconds per handshake) is detected and paced one handshake
  apart (warning `The server served one connection at a time`, INFO
  `backend.pace.serial_server`): expect a long scan, not "stopped answering".
  A fast one (OpenSSL `s_server`) is found at the end of the round of tests
  when some are inconclusive (evidence `held_connection`: a handshake waits for
  an idle connection), and those tests run again one at a time.
  Rerun with `--max-concurrent-vuln-tests 1 --max-concurrent-ciphers 1`
  (the second also bounds the suite enumeration the vulnerability checks run)
  before trusting them. Only BEAST reads a suite enumeration, of TLS 1.0/SSL
  3.0 only (none when the server has neither); with `--full` (or `-U` plus
  `-e/-E/-s/-F/-S/-P`) it reuses the cipher phase's lists, and an unfiltered
  protocol phase replaces the checks' own protocol scan. Single-check flags
  (`-H`, `--robot`, ...) always run one by one. Without a vulnerability test
  (`-U`, `--full`, `--fail-on` or a single check) the flag is refused (exit 1).
- **Inconclusive is a real answer.** Remote timing oracles (Lucky13, POODLE
  variants, ROBOT timing) stay Inconclusive on purpose, and inconclusive findings
  never lower the grade. A ServerHello selecting a suite the probe did not offer
  makes the weak-cipher checks (RC4/NULL/SWEET32/FREAK/Logjam export/CBC) and
  ROBOT inconclusive, not vulnerable; so does, for the weak-cipher checks, a
  ServerHello at another protocol version than the one probed (RC4, NULL,
  SWEET32, Lucky13 and FREAK also probe SSL 3.0 for that reason). An unanswered
  weak-cipher, CVE-2016-2107 or CBC-support (Lucky13, POODLE oracles) probe in a version the protocol scan found
  refused (reset/closed TLS 1.0 hellos) is a refusal under `-U`/`--full` or a
  default scan, but stays inconclusive for a single check (`--rc4` alone). In TLS 1.3, heartbeat is not probed and reads "Not visible
  (encrypted in TLS 1.3)" (`null` in JSON; RFC 8446 sends it in EncryptedExtensions) and secure renegotiation is not applicable. When no ALPN,
  signature-algorithm or client-CA probe completes, the terminal says
  "inconclusive" (`inconclusive: true` in JSON; a failed HTTP/3 request alone
  does not make ALPN inconclusive: it sets `http3_inconclusive: true`, with
  `http3_supported: false` meaning unknown, and the CSV/HTML HTTP/3 row reads
  "Inconclusive"), not "ALPN not enabled",
  "not supported" or "does not require client authentication". Insecure renegotiation
  is Vulnerable only when the server completes a legacy renegotiation;
  "RFC 5746 not supported" (also a ServerHello with no extensions at all) plus
  refused/ignored is not vulnerable. Client-initiated
  renegotiation (CVE-2011-1473) is its own finding (`CR-TLS-CLIENT-RENEGOTIATION-001`,
  run by `-U`/`--renegotiation`): Vulnerable (Medium, DoS threat) only when all 3
  requests are accepted, "mitigated" when refused after the first ones, Inconclusive
  when no TLS 1.0-1.2 session could be set up (SSL 3.0-only servers: no SSL 3.0 in
  the bundled OpenSSL); never changes the grade. A TLS 1.3-only
  server (protocol_version alert to TLS 1.2 hellos, or any refusal when the
  protocol scan found SSL 3.0/TLS 1.0-1.2 refused and TLS 1.3 supported, e.g.
  a PQ-only server's handshake_failure) is Not vulnerable to both
  renegotiation findings, Heartbleed, CCS, Ticketbleed, CRIME and TLS_FALLBACK_SCSV ("no
  fallback possible"; a single older protocol stays Inconclusive, as SSL Labs), as in testssl.sh, and its
  GREASE probes are re-sent offering TLS 1.3 instead of ending inconclusive. A server without TLS 1.3 is Not vulnerable to 0-RTT replay (not inconclusive). CRIME re-sends a hello unanswered for 3 s once (one-connection-at-a-time servers queue it). ALPN falls back to OpenSSL for servers rustls cannot reach. Intolerance baselines offer CBC/DHE suites too. GREASE hellos (and their baseline, a raw hello, no longer rustls) also offer legacy CBC/DHE/RSA/NULL/anonymous suites, so TLS 1.0-only or CBC/DHE/NULL/anon-only servers get a GREASE verdict. Winshock (MS14-066) is
  never Vulnerable: it is Not vulnerable only on TLS 1.3, a non-Schannel suite
  or accepted MS14-066 AES-GCM suites (0x9C-0x9F), otherwise Inconclusive.
  Heartbleed is Not vulnerable only when no TLS 1.0-1.2 probe failed (a timeout or
  kept throttled reset on one protocol leaves a clean result Inconclusive; an alert
  or close to a version is not a failure); its clean details name the versions the
  server negotiated ("over SSLv3" on an SSL 3.0-only server). LOGJAM measures the DH
  group of legacy-DHE-only and SSL 3.0-only servers over a raw hello (not inconclusive).
  Like every check, the POODLE padding-oracle probes run once per resolved
  address (one scan per IP, merged worst-case), with or without `--test-all-ips`
  (worst = vulnerable > potential exposure > inconclusive > not vulnerable; a clean
  address never cancels another's potential exposure, e.g. Lucky13 or 0-RTT). Zombie POODLE /
  GOLDENDOODLE / Sleeping POODLE send padcheck's encrypted record vectors over CipherRun's own
  TLS 1.0-1.2 CBC handshake (RSA/DHE/ECDHE; AES, 3DES, Camellia, ARIA and SEED on any OpenSSL
  build, the last three encrypted in Rust; alerts decrypted), once per accepted CBC family
  (protocol x cipher x MAC; up to 6 tested: first pick per protocol, then other
  protocol/cipher pairs, then MAC variants; untested ones are named in the details):
  Vulnerable when any family shows the same reaction difference in 3/3 rounds (Zombie: valid
  vs invalid MAC under invalid padding; GOLDENDOODLE: valid vs invalid padding under an invalid
  MAC), Not vulnerable when every tested family is identical, Inconclusive on errors or with no
  testable family (e.g. Camellia-only); the details name the deciding family (a failed probe
  is retried once; a second failure makes that family inconclusive; an incomplete family
  discovery makes a clean verdict inconclusive). Sleeping POODLE
  (first family only) is never more than inconclusive, and Not vulnerable only when the
  95% CI of the timing difference is entirely below 15 ms (else Inconclusive). OpenSSL 0-Length is
  CVE-2019-1559 (TLS CBC zero-length padding oracle, not SSL 3.0), tested with
  encrypted valid/invalid-padding records over every tested family: Vulnerable only when valid
  padding keeps the connection open and invalid padding closes it in 3/3 rounds of a family
  (needs an app that calls SSL_shutdown twice, e.g. not `openssl s_server`). Cost: 6
  connections per family per check (<=36), Sleeping 60; each probe waits up to 3 s, so servers
  that never close take minutes.
  CVE-2016-2107 sends the same handshake one record of two blocks of pure valid padding per
  AES-CBC/SHA-1 (TLS 1.0-1.2) and AES-CBC/SHA-256 (TLS 1.2) family: record_overflow twice =
  Vulnerable (AES-NI OpenSSL 1.0.2g), bad_record_mac/decryption_failed everywhere = Not
  vulnerable, anything else or SHA-384-only AES-CBC = Inconclusive.
  CCS injection needs a ServerHello before injecting and STARTTLS injection a
  completed TLS handshake after STARTTLS; without them the check is
  Inconclusive, not clean. Ticketbleed "not applicable" means a full TLS 1.0-1.2
  handshake yielded no session ticket, or an SSL 3.0-only server announced none.
  Opossum (CVE-2025-49812, TLS desynchronization) is the only `-U` check that
  connects to another port: it sends `GET /` with `Upgrade: TLS/1.0` to port 80
  of the scanned IPs (through `--proxy` when set). Vulnerable = `101`/`426`
  naming `TLS/x`; any other HTTP reply or a refused port 80 = not vulnerable;
  timeouts and non-HTTP replies = Inconclusive; STARTTLS targets are not tested.
  It is not a CVE-2022-0778 check (that bug cannot be probed safely).
- **Session resumption** (protocol rows, `session_resumption_caching` /
  `_tickets`) is probed per row, each handshake pinned to that row's protocol.
  Caching = a resume with tickets disabled (`null` on TLS 1.3); tickets = a
  ticket the server issued and then accepted (RFC 5077 up to TLS 1.2,
  NewSessionTicket on TLS 1.3), so `-no_ticket` servers show tickets on TLS 1.3 only. On direct TLS the probe sends one `HEAD /` so
  servers that hold TLS 1.3 tickets until they write (Google, Cloudflare) send
  them. Handshakes use every local OpenSSL suite at security level 0 (anon/NULL
  servers too; 3DES/RC4-only servers stay `null`: the linked OpenSSL lacks them).
  `null` = no verdict. The terminal "Protocol Features" block prints
  these rows plus heartbeat and secure renegotiation per protocol
  ("Not measured" = `null`, "N/A (TLS 1.3)" for reneg/caching on TLS 1.3;
  XML omits both elements on TLS 1.3 rather than calling them inconclusive).
- **TLS intolerance** checks conclude only when the server accepts the
  baseline ClientHello (a ServerHello); the probes fall back from TLS 1.2 to
  TLS 1.3 hellos for TLS 1.3-only servers. A check left inconclusive means the
  server refused both baselines, the variant could not be delivered (connect
  refused/timed out twice, e.g. rate limiting) or the baseline re-check after a
  refused variant failed (details say which), not that it is tolerant or
  intolerant. A refused variant counts only if the baseline re-check passes.
  Every hello, baseline included, sends SNI, so name-routed hosts compare the same vhost.
  `version_intolerance` covers client_version 0x0304 (no supported_versions,
  SSL Labs' version intolerance) and record-layer version 0x0305.
  `incorrect_sni_alerts` = SSL Labs' check: a warning `unrecognized_name`
  alert on a handshake that completes for the scanned name (Apache vhost
  misconfig, breaks Java); a fatal alert for unknown names is not it.
  `uses_common_dh_primes` offers DHE suites only (ECDHE preference can't hide
  DHE) and flags only known primes <= 1024 bits; ffdhe2048/RFC 3526 = clean.
  It is a key exchange weakness, shown in its own "DH Prime Check" terminal
  section / HTML-CSV table, not counted among the intolerance issues.
- **HTTP header grade (`--headers`)** reads headers the way browsers do:
  non-ASCII header bytes are decoded lossily (U+FFFD), never a phase failure;
  repeated headers use the first HSTS / X-Content-Type-Options value, the
  X-Frame-Options value set and the last known Referrer-Policy token; an HSTS
  header repeating a directive is invalid (browsers drop it: no HSTS, no A+); CSP
  `frame-ancestors` replaces X-Frame-Options; `'unsafe-inline'` next to a
  nonce, hash or `'strict-dynamic'` is not flagged, and inline style alone
  (no inline script) is only `INFO`, like `Access-Control-Allow-Origin: *`
  (with or without credentials, which browsers refuse with `*`) and
  `X-XSS-Protection: 1; mode=block` (not scored). Redirects are followed (max
  10, https only): content headers are graded on the final page, cookies on
  every hop,
  HSTS on the first response of the scanned host. Check `redirect_chain`: a hop
  with `not_followed` (loop, not_https, private_address outside `--allow-cidr`/without
  `--allow-private`, fetch_failed...) means the grade is for that 3xx response.
  The server-time check uses `Date + Age`, so a CDN cache hit is not skew.
  A server rustls can't handshake with (CBC-only, static-RSA GCM) is fetched
  through OpenSSL with browser suites and Chrome's pinned sigalgs/groups
  (`http.headers.openssl_fallback`); a TLS 1.0/1.1-, DHE-, 3DES-, RC4- or
  SHA-1-signature-only server gets no header grade, as no current browser
  opens it.
  Score and grade ARE Mozilla Observatory v2's (A+..F, score can exceed 100;
  bonuses only when penalties leave >= 90); `observatory_tests` (every
  format: "Observatory Tests" in terminal/CSV/HTML) lists each test's result
  and modifier, the `issues` list is informational (SRI/redirection/CORS
  deductions raise no issue, so read the tests to see why a grade dropped). CORS comes
  from an extra `OPTIONS` preflight to the final URL with Observatory's Origin
  (credentialed reflection = universal-access -50; failed preflight = not
  implemented, so a GET-only ACAO header is not graded). Expected
  gaps vs Observatory: HSTS over a certificate that does not verify
  (self-signed lab servers!) is `hsts-invalid-cert` -20, as on Observatory;
  HSTS taken from the first response (apex redirects with
  short max-age score lower), page body
  (SRI, `<meta>` CSP/referrer) read up to 2 MiB and not through a `--proxy`
  tunnel (`--sni-name`/SOCKS), `hsts-preloaded`
  (+5) and `redirection-all-redirects-preloaded` only with `--hsts-preload`
  (without it a preloaded apex redirecting to `www` gets
  `redirection-off-host-from-http` -5; with it every route host is looked up). `redirection` requests
  `http://<host>/` on port 80 of the scanned IP; port 80 closed =
  `redirection-not-needed-no-http` (0, like Observatory); omitted from
  `observatory_tests` under a SOCKS proxy or a redirect to a private address.
  Cookie attributes parse like browsers: `Secure=true` is Secure, names are
  case-insensitive, last `SameSite` wins, unknown SameSite = none. Cookies
  come from the HTTPS redirect chain, which is Observatory's jar too (its
  port-80 session has its own, unread jar); a cookie result that differs is
  usually region-dependent cookies (cloudflare.com sets a non-Secure `_ga`
  for Observatory's scanner but not from every region, -5 there), not a
  CipherRun miss.
- **`--no-check-certificate`** ignores trust only in the grade; the certificate
  facts are still reported, and weak-key / incomplete-chain caps still apply.
- **Compliance** fails closed: a missing certificate fails key-size and
  signature rules (which, like `--policy` certificate rules, judge the leaf
  and every intermediate, not the self-signed root; an unknown key size fails
  both compliance and `--policy` `min_key_size`; key types: `rsassaPss` keys
  are sized and judged as RSA, DSA by p against the RSA minimums, Ed25519/
  X25519 report 256 bits, Ed448 456, X448 448, judged as EC; ML-DSA/SLH-DSA/
  composite keys have no size and pass as FIPS 204/205-approved; GOST and
  unknown key types fail key-size rules as `Unrecognized Key Type`; a Debian weak
  key fails them as Critical `Compromised Key` at any size), a protocol denied on any
  backend of a multi-IP host fails, so does a weak/expired/untrusted
  certificate served by any backend (finding prefixed `Backend <ip>:`), and so
  does a required protocol missing on one backend (named the same way; cipher
  findings end `on backend <ip>` when only some backends offer the suite; a
  backend lacking a `required_patterns`/preferred suite is `Backend <ip>:`; with
  `--mx` each MX host is a backend, `Backend <mx host>:`), a denied protocol with an inconclusive
  probe is a compliance warning and a `--policy` violation (not a pass; a
  required protocol with an inconclusive probe fails "could not be determined",
  not "not supported"),
  a `--policy` `vulnerabilities.prohibited` name fires on a confirmed finding or
  potential exposure only; an inconclusive or `not_executed` check is the
  `vulnerabilities.inconclusive` violation (same action), never "detected"
  (in compliance `not_executed` checks are the warning `Vulnerability Checks
  Not Executed`, never a pass of PCI-6.3.3 and the like; a vulnerability
  phase that ran no check makes `--policy` say `vulnerabilities.not_evaluated`),
  NULL-cipher prohibitions include the RFC 9150 integrity-only TLS 1.3 suites
  (`TLS_SHA256_SHA256`, `TLS_SHA384_SHA384`),
  anonymous suites fail every pack's cipher rules (no certificate is sent),
  IDEA (64-bit blocks) is denied wherever 3DES is,
  an accepted protocol whose suites were not enumerated fails cipher rules
  (`Cipher Suites Not Enumerated` / `ciphers.enumeration`; partial = warning),
  and NIST SP 800-52r2 compliance (and FIPS PQC) fails a TLS 1.2-only server;
  missing forward secrecy is only a warning in NIST SP 800-52r2 (NIST-3.2,
  "prefer ephemeral keys"), PCI DSS, HIPAA, GDPR and SOC 2 (`ForwardSecrecy`
  `preferred: true`), and so is missing AEAD in SOC 2, GDPR and HIPAA (a
  requirement's declared severity matches its outcome: High/Critical can
  fail, Medium or lower only warns); PCI IDs follow PCI DSS v4.0.1 (`PCI-4.2.1-protocols`,
  `-ciphers`, `-forward-secrecy`, `-key-strength`, `-signatures`,
  `-certificates`, `-aead`, `PCI-6.3.3`; old `PCI-4.2.2`..`4.2.8` are gone);
  HIPAA IDs follow 45 CFR 164.312 paragraphs (`HIPAA-164.312-e-1-protocols`,
  `-e-1-certificates`, `-e-1-key-strength`, `-e-1-signatures`, `-e-2-i-aead`,
  `-e-2-ii-cipher-suites`, `-e-2-ii-weak-ciphers`, `-e-2-ii-forward-secrecy`,
  `HIPAA-164.308-a-8`; old map in README);
  `PCI-4.2.1-certificates` checks revocation: revoked fails, but without
  `--phone-out` (or on OCSP unknown/error) it is only a warning
  (`--policy` `require_revocation_check`: revoked =
  `certificates.require_revocation_check`, unconfirmed or not looked up =
  `certificates.revocation_unverified`, no certificate =
  `certificates.revocation_missing`, all with the rule's action);
  FIPS PQC also fails without an ML-KEM group (Kyber draft does not count,
  `--no-groups` fails it closed).
  Signature names: RSASSA-PSS is `rsassa-pss-<hash>` and judged by that hash;
  Ed25519/Ed448 pass PCI/GDPR/SOC 2 but are a Medium "not in allowed list"
  for NIST SP 800-52r2 and HIPAA and a High one for Mozilla (by design, per
  their sources).
- **Mozilla compliance = guidelines 6.0**: `mozilla-intermediate` is an
  allow-list (ECDHE AES-GCM/ChaCha20 for TLS 1.2 + the 3 TLS 1.3 suites); CBC,
  DHE-RSA-GCM and static RSA suites fail MOZ-INT-2. Certificate type/curve
  (MOZ-MODERN-8: ECDSA P-256/P-384 only, so an RSA certificate fails modern;
  MOZ-INT-10: ECDSA or RSA) and `certificate_signatures` (leaf only, outside
  the list = fail via `not_allowed_severity: high`; other packs' signature
  allow-lists only warn) judge the server certificate, not its intermediates.
- **NIST SP 800-52r2 compliance is an AES-only allow-list** (NIST-3.3.1, also
  applied by HIPAA as HIPAA-164.312-e-2-ii-cipher-suites via `rules_from`):
  almost every public server offers TLS_CHACHA20_POLY1305_SHA256, so it fails
  NIST-3.3.1 by design (not NIST-approved; FIPS-mode servers turn it off).
- **Policy `min_strength: HIGH` = 256-bit only**: it fails AES-128 suites,
  including TLS 1.3's mandatory `TLS_AES_128_GCM_SHA256`; use `MEDIUM` (the
  examples do) to reject RC4/3DES/IDEA/DES/EXPORT/NULL only.
- **`--policy` YAML is strict**: an unknown or misspelled key (or one beside
  the `policy:` wrapper) is a load error naming the field, never ignored.
- **Policy `extends` deep-merges** (Helm values): a child section inherits
  the parent's unset fields (and `action`); child lists replace, `null`
  clears, `exceptions` accumulate.
  `certificates.missing` (no chain retrieved) uses the section's `action`.
- **Legacy-only servers.** Probes that only need a finished handshake (the TLS 1.2 support probe, client-initiated renegotiation, Ticketbleed, BREACH, the TLS stage of the STARTTLS injection check, the CVE-2016-2107 AES-CBC check, the Winshock fingerprint, the delegated-credential probe and the client-CA fallback handshake)
  use OpenSSL security level 0 with every suite, so TLS 1.0-only, SHA-1-signing,
  DH-1024, anonymous- or NULL-suite servers get real verdicts, not a local-policy inconclusive.
  A TLS 1.2 ServerHello followed by a failed handshake (server demands a client
  certificate) still counts as TLS 1.2 supported.
  JA3S retries a refused hello with legacy suites/versions, then with PQ-only groups
  (X25519MLKEM768 share), and fingerprints the answer it gets;
  a server refusing all three has null JA3S and an INFO `fingerprint.refused` log, not an error.
- **Verify discrepancies with openssl before calling them bugs**, for example
  `openssl s_client -connect h:443 -servername h -tls1_2 -cipher 'NULL:@SECLEVEL=0'`.
  For 3DES, RC4 or export ciphers you need a legacy OpenSSL 1.0.2 build. sslscan and
  SSL Labs have their own limits: SSL Labs cannot reach badssl.com hosts.
  sslscan 2.x lists no SSLv2/SSLv3 suites, EXP1024, draft ChaCha (`cc13`-`cc15`),
  static ECDH or PSK suites; CipherRun does, so extra rows there are not FPs.
  SSLv2 suites come from one SERVER-HELLO (the server lists every shared kind;
  hexcodes are 3 bytes, e.g. `0700c0`) and are never server-ordered.
- **`--sleep`/`--delay`** only space out cipher-enumeration probes.
- **Certificate filters** (`-x`, `-m`, `-r`, `-u`, ...) apply to mass scans
  (`-f`, `--cidr`, `--asn`) only; a single target, `--mx` or `--scan-all-ips`
  refuses them (exit 1).
- **`--dns` / `--response-only`** are single-target views (refused with `--mx`,
  mass scans and `--scan-all-ips`); `--dns` runs the certificate phase.
- **Rate limits.** badssl.com and other shared hosts limit bursts: scan them one
  at a time and allow 300 s or more.
- **Schannel closes instead of alerting.** Exchange Online/IIS end a hello
  with an unshared suite by a clean close; it counts as "not offered" only when
  the server accepted a suite of that protocol and the known-good suite still
  completes after the enumeration (otherwise `failed_probes`). Timeouts
  always stay `failed_probes`.
- **Connection limiters reset probes.** A reset suite is re-probed after 10 s;
  if it answers, resets are throttling: they are retried and probes are paced
  (250 ms to 2 s apart), so the enumeration takes minutes (log event
  `cipher_test.rate_limited`). Resets that repeat stay `failed_probes`.
  Protocol probes and the shared vulnerability probes detect it too (`-p` or
  `-U` alone): a reset pauses the backend 10 s and reruns the probe; an answer
  paces the whole scan (`backend.rate_limited`), a repeat reset keeps its
  meaning (protocol "not offered"), also when another probe of the same
  burst was answered first (`backend.rate_limited.withdrawn`; google.com
  resets one protocol hello on every address). That case is first re-run
  after another 10 s at the 2 s pace (`backend.rate_limited.contested`), so a
  limiter slower than 250 ms (1 connection/s) stays throttling instead of
  turning every reset into "not offered". A refused connect after taken ones is
  handled the same way. Probes judged on a reset (PQ ClientHello tolerance,
  TLS intolerance, session-resumption handshakes and TLS 1.3 ticket wait,
  renegotiation)
  rerun it too; one still reset on a throttling backend is inconclusive
  (protocol and DROWN SSLv2 hellos too, not "not offered"). A
  per-key-type certificate handshake that stays reset or silent is a
  `scan_warnings` entry, not "no such chain".
  So is a client simulation cut short that way, by a timeout or by a failed
  connect: inconclusive, not "cannot connect". A STARTTLS injection
  conversation cut short by a reset is inconclusive, not "not vulnerable";
  a 421/454 refusal or no greeting/reply in time before its STARTTLS go-ahead
  after the server took scan sessions is retried as throttling (a block
  leaves it inconclusive).
- **STARTTLS refusals are throttling, not suite verdicts.** A probe session
  turned away before the hello (`421` per-client session limit, `454`, no
  greeting in time) is re-probed after 10 s and again 60 s later: if taken,
  refused suites are retried paced with a capped concurrency
  (`cipher_test.sessions_throttled`); if both are refused the client is blocked and the enumeration stops
  (`cipher_test.sessions_refused`, remaining suites `failed_probes`). fastmail
  MX blocks a scanning IP for hours ("Too many timeouts"): rescan later from
  another IP, not at once. The pace and block are shared by every phase and
  every address of the host, and by concurrent scans of the same address in
  one process (API jobs, mass-scan targets; `--scan-all-ips` addresses), each of which reports it
  (`backend.sessions_refused` / `backend.sessions_blocked`): after a block, later probes are inconclusive
  ("the server blocks sessions from this client"), never a TLS verdict, and a
  scan warning says so; only probes of that scan the block turned away make
  it incomplete (exit 1), not another job's. A block expires: after 60 s one connection (from any
  scan) probes it alone; a taken session lifts it (`backend.block.lifted`), a
  refusal doubles the wait up to 30 min (`backend.block.rearmed`). The pace
  recovers: 60 s without throttling halves it (`backend.pace.recovered`).
  Refusals at the same share of sessions however slow the pace (every 5th
  STARTTLS `454`) are retried at once once a quick retry is taken
  (`backend.refusals.rate_independent`) without raising the pace (the pace
  already built stays until recovery windows halve it); a refused quick retry goes through
  the cooldown/block path, and the status ends once more retries are refused
  than taken (`backend.refusals.rate_dependent`). STARTTLS multi-IP targets scan one address at a time;
  any throttled backend also serializes the remaining addresses.
- **Mail servers rate-limit TLS.** Postfix answers STARTTLS with `454 4.7.0 too
  many new TLS sessions` after a burst. The cipher list then shows
  `failed_probes` > 0, the warning "cipher list may be incomplete" and a rating
  warning "... cipher list incomplete (N probes failed)" that withholds A+ (the
  letter grade is kept); a
  protocol whose probes all failed keeps an empty JSON entry with
  `failed_probes`, shows "Not enumerated" (naming the target as stopped answering when the
  cipher phase found it gone, otherwise connection errors or rate limiting)
  and a rating warning "... cipher
  suites not enumerated" (not "0 ciphers"). The
  certificate is fetched before the cipher probes, so it usually survives;
  later phases (client simulation, intolerance) fail with that 454 text. Treat it as
  "not assessed", not as a server verdict. Don't run parallel scans against the
  same MX.
- **Read the "Warnings" section** at the end of the summary. It lists phases
  that could not complete, with the error, and incomplete cipher lists. A
  missing certificate or empty client simulation is explained there.
  `--mx` lists each host's warnings under its row; multi-IP scans prefix
  them with the address.
  Files carry them too: JSON top-level `scan_warnings` (absent = none), XML
  `<scan_warnings>`, CSV/HTML "Scan Warnings", SARIF
  `invocations[].toolExecutionNotifications`, JUnit suite `<system-err>`.
  An unscanned multi-IP address (exit 1) is also a SARIF `error`
  notification with `executionSuccessful: false` and a JUnit `<error>`
  test case `address <ip>`; with `--mx`, a failed MX host or one of its
  addresses likewise (`mx host <host>` / `mx host <host> (<ip>)`), and each
  host's own scan warnings appear there prefixed `<host>: `. A phase that
  could not complete (exit 1) is also a SARIF `error` with
  `executionSuccessful: false` and a JUnit `<error type="phase_failed">`
  case `phase <phase>` (`phase <phase> (<ip or host>)`); only the default
  scan's implicit header request failing stays a `warning`.
- **SARIF/JUnit/`--fail-on` findings** are confirmed vulnerabilities plus
  certificate issues (`CR-CERT-*`, validator severity; revoked and
  Debian weak leaf key `CR-CERT-DEBIAN-WEAK-KEY-001` critical; multi-IP: every
  backend's certificate, `Backend <ip>:`; `--mx`: every MX host's,
  `MX <host>:` / `MX <host> (<ip>):`), offered deprecated
  protocols (`CR-TLS-PROTOCOL-*`: SSLv2 critical, SSLv3 high, TLS 1.0/1.1 low)
  and weak suites (`CR-TLS-CIPHER-*`: NULL/anonymous/export critical,
  DES/RC2/RC4 high, 3DES/IDEA medium), a DH group < 2048 bits
  (`CR-TLS-WEAK-DH-001`: < 1024 critical, else medium). So `--fail-on low` fails a server
  that offers TLS 1.0, and an expired or self-signed certificate fails
  `--fail-on high`. `--mx` adds high `CR-MAIL-DANE-FAILURE-001` (TLSA
  mismatch/unverifiable anchor/DNSSEC bogus) and `CR-MAIL-MTA-STS-ENFORCE-001`
  (MX not in an enforce policy, or its certificate invalid).
  SARIF rules carry `tags: ["security"]` and `security-severity` (9.5/8.0/
  5.5/2.0 for critical/high/medium/low, none for info) for GitHub code scanning.
  BEAST is low ("likely mitigated") when TLS 1.1/1.2 is also offered,
  medium only without them (testssl.sh `run_beast`).
- **Unreachable targets.** One TCP connect per resolved address, bounded by
  `--connect-timeout` (default 10 s). If none accepts, the scan is not started:
  `Error: cannot connect to 192.0.2.1:443 (connection timed out)`, exit 1 (with
  `--probe-status`, the failed probe is reported instead, exit 0). Mass/`--mx`
  scans record it as that target's failure and continue. A dual-stack host
  whose whole IPv4 or IPv6 family gets no answer (no route, timeouts) while
  the other answers has that family skipped with a warning; a family that
  only *refuses* is not skipped: its addresses are failed addresses of the
  multi-IP scan (`localhost` on an IPv4-only server: `::1 ... connection
  refused`, results cover the other addresses). With `--first-ip-only`
  the first resolved address itself must accept (a later live address does not
  count; the error lists the live ones to pin with `--ip`). The same check
  sends one ClientHello (after STARTTLS/RDP negotiation) and waits
  `--socket-timeout` (default 10 s) for any reply, even a close: an address
  that accepts TCP but stays silent fails the same way (`connection accepted,
  but no reply to a TLS ClientHello; not a TLS/SSL service?` / `no reply to
  the STARTTLS negotiation`; API 504 `TARGET_TIMEOUT`; a failed address in
  multi-IP scans, recorded from this one check, not probed again). Silence is retried once with an SSLv2 CLIENT-HELLO (an
  SSLv2-only server ignores TLS hellos), so refusal takes ~2x the socket
  timeout. A reply that is not a TLS/SSLv2 record (plain HTTP, SMTP or SSH
  on the port) fails at once: `the reply to a TLS ClientHello is not TLS/SSL
  ("HTTP/1.0 400 Bad"); not a TLS/SSL service`, plus `try -t smtp` (ftp/lmtp/nntp/imap/pop3/sieve/irc/xmpp/ldap/mysql) when the reply is that protocol's plaintext greeting and no `-t` was given, exit 1 (API 502
  `TARGET_HANDSHAKE_FAILED`, also for a failed RDP negotiation; the quoted bytes stay out of the API message), never a report of "Not supported" protocols.
  A refused STARTTLS upgrade (SMTP `554` greeting, e.g. GMX for a client
  without a matching PTR; no STARTTLS capability; `454`) fails the same way:
  `connection accepted, but the STARTTLS negotiation failed: <reply>`, exit 1,
  API 502 `TARGET_HANDSHAKE_FAILED` (it used to be all-inconclusive, exit 0). Behind `--proxy` it runs through the tunnel (`the proxy could not
  connect to it (<proxy status line / SOCKS5 reply>)` = proxy refused or
  failed the CONNECT); skipped only for a UDP-only `--quic` scan (no
  UDP liveness check: QUIC silence = inconclusive verdict), not for `--quic`
  beside TLS protocols/`--ech`/other TCP checks.
- **`probe_status` in JSON** is the connectivity preflight, which runs only
  with `--probe-status`, `--pre-handshake` or `--ocsp`; otherwise it reads
  `NotAttempted` (single- and multi-IP alike), not a failure. `Warning` with
  `success: true` means the preflight ran, failed, and later phases connected.

## Developing (quick reference)

```bash
cargo fmt --all && cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test -p cipherrun --all-features --lib <filter>
CIPHERRUN_TEST_POSTGRES_URL=postgres://... RUST_TEST_THREADS=1 \
  cargo +nightly llvm-cov --workspace --all-features --all-targets --locked --summary-only   # must stay 100%
```

An unused dependency is a build error (`unused_dependencies = "deny"` in
`[workspace.lints.cargo]`); a dependency used only behind a feature must be
`optional` and enabled by that feature (`scripts/quality-gates.sh` checks each
reduced feature build).

Follow AGENTS.md: Conventional Commits, push only `main`, README upkeep, logging
rules, fix what you find, and keep this skill current.
