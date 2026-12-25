# Validation coverage

CipherRun publishes executable evidence separately from detector implementation.
The controlled Docker lab currently proves the TLS negotiation boundary used by
configuration-inference checks. It does not turn a weak configuration into proof of
a historical implementation CVE.

Run `make lab-validate` to scan isolated `legacy-tls`, `legacy11-tls`, `weak-tls`, and `modern-tls` endpoints with
CipherRun, sslscan, SSLyze, testssl.sh, TLS-Scanner, and OpenSSL. Raw output is written below
`results/differential/`; no fixture exposes a host port or reaches the public Internet.
Each run also publishes `fixture-metadata.json`, which records expected results,
false-positive/false-negative notes, and safety classification for every fixture.

| Check family | Method | Positive fixture | Negative fixture | Differential tools | Current limitation |
|---|---|---|---|---|---|
| TLS 1.0 / BEAST-era prerequisites | Configuration inference | `legacy-tls` | `modern-tls` | All four | Protocol posture only; no exploit claim |
| TLS 1.1 legacy negotiation | Configuration inference | `legacy11-tls` | `modern-tls` | All four | Protocol posture only; no exploit claim |
| TLS 1.2 CBC / Lucky13 prerequisites | Configuration inference | `weak-tls` | `modern-tls` | All four | Prerequisites only; no exploit claim |
| TLS 1.3 availability | Protocol negotiation | `modern-tls` | `weak-tls` | All four | Negotiation coverage only |
| QUIC listener discovery | UDP Version Negotiation probe | Explicit `--quic` target | Closed/filtered UDP port | CipherRun | Listener response only; does not claim HTTP/3 application support |
| HTTP/3 application support | `reqwest` HTTP/3 prior-knowledge request over QUIC | ALPN phase on a reachable HTTPS target | Closed/filtered UDP port | CipherRun | Requires a routable UDP path and returns inconclusive on transport loss |
| ECH | HTTPS/SVCB `ech` discovery plus rustls ECH TLS 1.3 handshake, one retry with the server's `retry_configs` | Explicit `--ech` target publishing a compatible ECH config (`accepted`, or `accepted_after_retry` for a stale record) | No `ech` parameter (`not_published`) or a server that does not decrypt the inner hello (`rejected`) | CipherRun | Uses the system resolver and the first address; DNS/network failures are `inconclusive`; the outer certificate is not checked against the public name |
| Delegated credentials (RFC 9345) | ClientHello extension 34 in one OpenSSL TLS 1.3 handshake; the decrypted leaf `CertificateEntry` is checked for DelegationUsage, digitalSignature, expiry, 7-day maximum, offered key scheme and leaf signature | Local OpenSSL server attaching a signed credential (unit test) | cloudflare.com, www.facebook.com, example.com (`not_offered`); TLS 1.2-only badssl port 1012 (`not_offered`, TLS 1.2) | CipherRun | No public server serving credentials found; the delegated key's CertificateVerify is not checked |
| Server interoperability | TLS 1.2/1.3 listeners behind nginx, Apache, HAProxy, Envoy, and Caddy | `*-interop` services in the isolated Compose lab | TLS 1.0/1.1 disabled on each service | CipherRun, sslscan, SSLyze, testssl.sh, TLS-Scanner, OpenSSL | Listener posture only; application-specific behavior and load-balancer fleets require separate fixtures |
| STARTTLS negotiation interoperability | SMTP, IMAP, POP3, XMPP, PostgreSQL, MySQL, and LDAP capability/upgrade negotiation | `starttls-interop` | `starttls-negative` | CipherRun `--starttls-only`, OpenSSL transcripts | Negotiation boundary only; no TLS handshake, authentication, injection, Opossum, or historical CVE exploit claim |
| BEAST | Active/configuration probe | `legacy-tls-beast` | `modern-tls-beast` | CipherRun | TLS 1.0 CBC posture signal; no browser exploit claim |
| SWEET32 | Wire-level cipher probe | `sweet32-tls` | `modern-tls-sweet32` | CipherRun | Synthetic 3DES ServerHello; no birthday attack claim |
| FREAK, LOGJAM, RC4, NULL | Wire-level cipher probe | `weak-ciphers-tls` | `modern-tls-weak-ciphers` | CipherRun | Synthetic legacy ServerHello classification; no exploit claim |
| CRIME | TLS ServerHello compression negotiation | `crime-tls` | `crime-patched-tls` | CipherRun | Synthetic DEFLATE/null negotiation only; no secret-recovery attack claim |
| Heartbleed | Active heartbeat probe | `heartbleed-tls`; pinned OpenSSL 1.0.1c smoke via `make external-fixture` | `heartbleed-patched-tls`; pinned OpenSSL 1.1.1m TLS 1.2 control | CipherRun + OpenSSL client smoke | `docs/external-vulnerable-fixtures.json` records digests, expectations, safety, and transcript paths; the image pair proves legacy reachability and a patched control, while CipherRun confirmation remains a separate compatibility gate and is not inferred from version strings |
| CCS Injection | Active early-CCS probe | `ccs-tls` | `ccs-patched-tls` | CipherRun | Synthetic CCS transcript; no vulnerable OpenSSL implementation claim |
| Ticketbleed | Active session-ticket probe | `ticketbleed-tls` | `ticketbleed-patched-tls` | CipherRun | Synthetic session-ID transcript; no F5 BIG-IP implementation claim |
| ROBOT | Active RSA alert-oracle probe | `robot-tls` | `robot-patched-tls` | CipherRun | Synthetic RSA transcript; no vulnerable implementation or timing-oracle claim |
| POODLE classic (SSLv3) | Protocol negotiation | `poodle-tls`; pinned OpenSSL 1.0.1c SSLv3 fixture via `make external-fixture` | `poodle-patched-tls`; pinned OpenSSL 1.1.1m TLS 1.2 control | CipherRun + OpenSSL client smoke | SSLv3 prerequisite is now exercised against a pinned legacy implementation; no CBC padding oracle or browser exploit claim |
| POODLE variants, OpenSSL 0-Length, CVE-2016-2107 | Active probe | Every oracle check sends encrypted records (padcheck vectors / zero-length record) over CipherRun's own TLS 1.0-1.2 CBC handshake (RSA/DHE/ECDHE; AES and 3DES through OpenSSL, Camellia, ARIA and SEED in Rust, checked against the RFC 3713/5794/4269 vectors and OpenSSL 3 CBC output), once per accepted CBC family (protocol, cipher, MAC; up to 6), keys derived with the TLS PRF and checked by decrypting the server Finished, TLS 1.0 records chained on the Finished CBC residue, alerts decrypted with the server write key; the isolated CBC oracle lab (`poodle-variant-vulnerable-tls`, a real TLS 1.2 AES-CBC server that decrypts the next record itself and leaks MAC validity under invalid padding and padding validity under an invalid MAC) is Zombie POODLE and GOLDENDOODLE `confirmed_vulnerable` (and 0-Length, as it keeps valid-padding connections open); an OpenSSL 1.0.2q oracle server (decrypts the next record with the session's own read state over TLS 1.0-1.2, AES/3DES) is Zombie POODLE and GOLDENDOODLE vulnerable on every family, and its variant that leaks only on TLS 1.0 3DES is reported vulnerable on exactly that family; the same server limited to Camellia suites is Zombie POODLE, GOLDENDOODLE and 0-Length vulnerable on TLS 1.0, 1.1 and 1.2 CAMELLIA-CBC/SHA-1, limited to SEED vulnerable on SEED-CBC/SHA-1, and patched with only Camellia and SEED `not_vulnerable`; 0-Length verified live as vulnerable on OpenSSL 1.0.2q behind a server that calls `SSL_shutdown()` twice after an error, over TLS 1.2 AES and over a TLS-1.0-only 3DES-only configuration; handshakes with RSA, DHE and ECDHE (X25519, P-256, P-384), with and without extended master secret and with a certificate request, checked in unit tests by OpenSSL 3 accepting well-formed records over TLS 1.0, 1.1 and 1.2 (Camellia suites included where the linked OpenSSL has them); PRF checked against OpenSSL's RFC 5705 exporter | `poodle-variant-patched-tls`; OpenSSL 3 `s_server`; pinned OpenSSL 1.0.1c multi-version fixture (0-Length `not_vulnerable`, s_server never shuts down twice; CVE-2016-2107 `not_vulnerable`, bad_record_mac on every AES-CBC family, as 1.0.1c predates the Lucky 13 fix that introduced the bug); OpenSSL 1.0.2q and 1.0.2r behind the double-shutdown server (Zombie POODLE and GOLDENDOODLE `not_vulnerable`, only 0-Length differs on 1.0.2q), and 1.0.2r TLS-1.0-only 3DES-only `not_vulnerable`; pinned OpenSSL 1.1.1m GCM-only control; cloudflare.com (6 families incl. TLS 1.0 3DES), github.com, google.com all `not_vulnerable` | CipherRun + OpenSSL client smoke | The labs model Citrix/F5-style reaction differences, not a vendor implementation; at most 6 accepted families are tested (the rest are named in the details); ARIA-CBC is checked by test vectors only (no OpenSSL or GnuTLS server implements the ARIA-CBC suites); a server whose reaction takes over 3 s looks silent; Sleeping POODLE and CVE-2016-2107 have no reliable remote timing signal |
| BREACH | HTTP heuristic | `breach-tls` | `modern-tls` | CipherRun | Synthetic prerequisites only; no practical exploit demonstrated |
| Renegotiation, fallback SCSV, early data, GREASE | Negotiation/configuration | `renegotiation-insecure-tls`; `fallback-tls`; `early-data-tls`; `grease-intolerant-tls` | `renegotiation-secure-tls`; `fallback-patched-tls`; `early-data-patched-tls`; `grease-tolerant-tls` | CipherRun | Renegotiation now has an isolated RFC 5746/incomplete-handshake pair; the insecure candidate is intentionally inconclusive because remote proof of CVE-2009-3555 requires completing renegotiation |
| STARTTLS injection | Active STARTTLS command-pipelining probe | `smtp-injection`, `imap-injection`, `pop3-injection` | `*-injection-patched` | CipherRun | Synthetic transcripts validate the heuristic; no authentication or proxy deployment claim |
| Opossum (CVE-2025-49812) | RFC 2817 `Upgrade: TLS/1.0` on cleartext port 80 | Local fake HTTP servers answering `101 Switching Protocols` / `426` with `Upgrade: TLS/1.x` | Fake servers answering 301/403, ignoring the header, refusing port 80; live cloudflare.com, github.com, apache.org, httpbin.org (not vulnerable) | `src/vulnerabilities/opossum.rs` unit tests | Precondition only: proves the upgrade is offered, not that a desync exploit succeeds; FTP/POP3/SMTP pairs untested |
| CVE-2022-0778 parser harness | Isolated certificate-parser timeout harness | `make opossum-fixture` with pinned OpenSSL 1.1.1m and crafted DER certificate | `cipherrun-lab:<crate version>` OpenSSL 3.x control | OpenSSL parser harness only | Documents the parser bug; CipherRun has no remote check for it (it cannot be probed without crashing the peer) |
| Winshock | Platform inference | N/A | N/A | N/A | Cannot be confirmed by a generic remote TLS endpoint |

The release criterion is enforced by `scripts/validate-differential-evidence.sh`.
`make lab-validate` fails unless all 58 published fixtures have a positive and
negative description, an expected result, false-positive/false-negative notes,
an explicit safety classification, a structured result, and a non-empty captured
CipherRun transcript at `results/differential/<fixture>.cipherrun.txt`. These
artifacts validate the detector contract; synthetic and isolated fixtures still
do not claim implementation-level exploitation of a historical CVE.

## SSL Labs grade comparison (December 2026)

SSL Labs API v3 grades, collected the same day as the CipherRun scans:

| Host | SSL Labs | CipherRun | Notes |
|---|---|---|---|
| github.com | A+ | A+ (94) | Match: HSTS max-age 31536000 on the base host |
| microsoft.com | A+ | A+ (94) | Match: HSTS max-age 31536000 on the base host's 301 |
| cloudflare.com | B | B (79) | Match (HSTS is sent, but the "+" only applies to an A) |
| google.com | B | B (79) | Match (no HSTS on google.com) |

The "+" follows SSL Labs: an A with no rating warnings plus HSTS with a
`max-age` of at least 180 days (15552000 s). No score earns it on its own.

SSL Labs answers "Unable to connect to the server" for every badssl.com host,
so badssl has no SSL Labs reference grade. CipherRun's badssl grades follow the
published SSL Labs caps:

| Host | CipherRun | Why |
|---|---|---|
| 3des.badssl.com | C (64) | 3DES with TLS 1.1 or newer caps the grade at C |
| mozilla-intermediate.badssl.com | C (64) | No TLS 1.2 caps the grade at C |
| rc4.badssl.com | F | Only RC4 suites are offered |
| static-rsa.badssl.com | F | NULL-SHA is accepted; openssl 3.5 confirms with `-cipher NULL:@SECLEVEL=0` |
| mozilla-modern.badssl.com | A- (84) | No forward-secrecy or protocol caps |
| cbc, dh480, dh512, mozilla-old, sha256 (.badssl.com) | B (79) | TLS 1.0/1.1 still enabled |
