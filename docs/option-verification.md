# CLI option verification matrix

This records, flag by flag, a real invocation of the `cipherrun` CLI and every
subcommand option, the target it ran against, what was observed, what it was
checked against, and the verdict. It was produced on 2026-12-21 against the
release build of `main` (after the accuracy fixes listed by
`git log ca54fa7d..`), on macOS/arm64.

Verdicts:

- **verified**: the invocation ran and the documented effect was observed and checked.
- **fixed in `<commit>`**: the invocation exposed a defect; the fix (with a regression test) is in that commit and the flag was re-run afterwards.
- **verified (note)**: works as documented, with a limitation worth knowing.
- **not verified here**: the reason is given; nothing in this column was claimed without running it.

## Test lab

All local services listened on loopback only and were scanned with `--allow-private`.

| Name | Address | What it is |
|---|---|---|
| modern | `127.0.0.1:19443`, `[::1]:19443` | OpenSSL 3.5 `s_server -www`, TLS 1.2/1.3, leaf signed by a private test CA |
| legacy | `127.0.0.1:19450` | OpenSSL 1.0.2 `s_server -www` (in a container) with `ALL:eNULL:EXPORT:SSLv2`, SSLv2-TLS 1.2, zlib compression, 1024-bit DH |
| mtls | `127.0.0.1:19445` | OpenSSL 3.5 `s_server -Verify 1` requiring a client certificate from the test CA |
| expired | `127.0.0.1:19446` | expired (2020-2021) certificate for `wrong.example` |
| selfsigned | `127.0.0.1:19447` | self-signed certificate |
| https-logger | `127.0.0.1:19448`, `[::1]:19448` | Python TLS server logging SNI, connections (with timestamps) and HTTP request headers; replies with HSTS etc. and gzip when asked |
| STARTTLS mocks | `19525` SMTP, `19524` LMTP, `19143` IMAP, `19110` POP3, `19021` FTP, `19119` NNTP, `19419` ManageSieve, `19667` IRC, `19222`/`19269` XMPP, `19389` LDAP, `19432` PostgreSQL, `19306` MySQL, `19339` RDP (X.224) | protocol-faithful upgrade then TLS 1.2+; every command received is logged |
| proxy | `127.0.0.1:19480` | HTTP CONNECT proxy that logs each tunnel |
| webhook | `127.0.0.1:19490` | HTTP receiver logging alert bodies |
| SQLite | `scratch/h.db` | database for `--db-config` |

Public targets (sequential, lightly): `github.com`, `cloudflare.com`, `crypto.cloudflare.com`, `gmail.com` MX, public CT logs.
Reference tools: `openssl s_client` 3.5 / 1.0.2, `sslscan` 2.2.4, the lab's own logs.

## Fixes made during this run

| Commit | Defect |
|---|---|
| e9654126, 94d0943b | Every clap rejection (unknown flag, `--fail-on extreme`, `--profile nope`, missing value) printed only `failed before logging was initialized (error_code=other)`. Now the flag name, valid values and clap's suggestion are shown, without echoing the rejected token. Missing user-named files (`--policy`, `-f`, `--api-config`, `--monitor-config`, `diff`/`remediate`/`pqc` inputs) and mTLS key errors are now explained too. |
| 8dfde8ee | `--store` without `--db-config` exited 1 with no reason; now rejected up front with `--store requires --db-config <FILE>`. |
| a20167b2 | Protocol table coloured an offered SSLv2/SSLv3/TLS 1.0/1.1 green and a refused one red. |
| 95f412f8 | `--scan-all-ips` ignored `--allow-private`/`--allow-cidr` (refused `localhost` while telling the user to pass the flag already passed). |
| afadf94f | `--ct-json` interleaved the human statistics block into the JSON-lines stdout; statistics now go to stderr in JSON mode. |
| 360a4475 | `--compliance <unknown id>` exited 1 with no reason; now lists the supported IDs. |
| 5b51463e | `--quic` was always Inconclusive on real servers: the probe used version 0 in a 22-byte datagram, which servers drop. It now sends a 1200-byte Initial with a reserved unknown version. Multi-address hosts also lost the QUIC row in multi-IP aggregation. |
| a353575c | DNS failures (`nonexistent.invalid`) and malformed targets (`"bad host:443"`, `example.com:99999`) exited 1 with no reason; the reason is now shown on stderr. |
| c8e2f6b2 | `--monitor` ignored `--allow-private`/`--allow-cidr`, so private hosts could not be monitored. |
| b4bdd250 | BREACH probes ignored `--user-agent`, `--reqheader` and `--basicauth`. |
| 8555e1fe | BREACH probes ignored `--sni-name`: they sent the target hostname (or no SNI for an IP target) as SNI and `Host`. |
| 3b6023c6 | The HTTP header phase (`--headers`) ignored `--sni-name`: it sent the target hostname (or no SNI for an IP target) as SNI and `Host`. |
| ae282e17 | Behind `--proxy` the HTTP header phase dropped `--sni-name` (reqwest CONNECTs to the URL host) and logged `http.headers.sni_ignored`. It now tunnels to the scanned IP itself and sends the override as SNI and `Host` inside the tunnel. |

## Matrix: target selection and input

| Flag | Invocation | Target | Observed | Reference / check | Verdict |
|---|---|---|---|---|---|
| `[URI]` | `cipherrun 127.0.0.1:19443 --allow-private -p` | modern | TLS 1.2/1.3 Y, others X | `sslscan` | verified |
| `-f, --file` | `-f targets.txt --allow-private -S` | modern, expired, selfsigned | all three scanned | target list | verified; missing file now explained (94d0943b) |
| `--mx` | `--mx gmail.com -p --connect-timeout 5` | gmail.com MX | 5 MX hosts resolved and scanned, 5 successful | DNS MX lookup | verified |
| `--mx` + `--pq-readiness --show-groups` | `--mx gmail.com --pq-readiness --show-groups --json f` (also outlook.com, protonmail.ch) | gmail/outlook/protonmail MX, port 25 reachable from here | Mail Transport PQC table + `pqc_summary`: gmail 5/5 hybrid (X25519MLKEM768, MLKEM1024), TLS 1.3, negotiated X25519MLKEM768; outlook 0/1 hybrid, TLS 1.3, negotiated `secp384r1 (P-384) (after HelloRetryRequest)`; protonmail 2/2 hybrid (X25519MLKEM768), negotiated X25519MLKEM768 | per-MX `advanced.key_exchange_groups` in the same JSON; `Negotiated` (profile `openssl-3.5-default`) matches `openssl s_client -starttls smtp` from OpenSSL 3.5.10 (gmail: X25519MLKEM768; outlook: HRR to secp384r1) | verified; `unreachable` path (port 25 blocked) covered by unit tests only, outbound 25 was open here |
| `--mx` (mail transport security) | `--mx gmail.com --show-certificates --resolvers 1.1.1.1 --json f` (also outlook.com, posteo.de; and without `--resolvers`) | gmail/outlook/posteo MX + their MTA-STS/TLS-RPT/TLSA records | gmail: MTA-STS valid enforce, 5/5 MX covered (exact + `*.` pattern), certs valid, TLS-RPT published, DANE not published; outlook: MTA-STS valid enforce (`*.olc.protection.outlook.com`), TLS-RPT https rua, no DANE; posteo: MTA-STS valid, 6 DANE-EE 3 1 1 records per MX, TLSA+address DNSSEC secure, one record matches each MX leaf; with the system resolver (strips DNSSEC) DANE = `indeterminate` | `dig TLSA _25._tcp.mx01.posteo.de @1.1.1.1` and `openssl s_client -starttls smtp ... \| openssl x509 -pubkey \| openssl pkey -pubin -outform DER \| openssl dgst -sha256` = `0becb1af...0cc419`, the record reported as matching | verified; mismatch, bogus, insecure, DANE-TA, PKIX usages, policy redirects/oversize/untrusted cert/timeouts, SSRF block covered by unit tests (fake DNS server, local HTTPS policy server) |
| `--mx` DANE-TA, MX DNSSEC, exports | `--mx bayern.de --show-certificates --resolvers 1.1.1.1 --json f --csv f`; `--mx posteo.de ... --html f --xml f` | bayern.de MX (DANE-TA 2 0 1 to a private "Bayerische DANE-CA"), posteo.de MX (DANE-EE) | bayern.de: `[MX DNSSEC: secure]`, mail.bayern.de `valid`, DANE-TA 2 0 1 `da368d95...` matches (chain verified leaf -> DANE-CA, leaf CN/SAN mail.bayern.de); CSV has the summary + DANE tables; posteo.de: MX DNSSEC secure, every MX `valid`, HTML `<h2>Mail Transport Security` + DANE `<h3>`, XML `<mx_dnssec>secure</mx_dnssec>` | `dig TLSA _25._tcp.mail.bayern.de` = `2 0 1 DA368D95...`; `openssl s_client -starttls smtp -showcerts` shows leaf CN=mail.bayern.de issued by CN=Bayerische DANE-CA whose DER SHA-256 = `da368d95...` | verified; chain_not_verified (forged/non-CA anchor), name_mismatch, wildcard, mx_insecure/mx_bogus/mx_indeterminate and export escaping covered by unit tests. Of ~45 DANE adopters checked, usage 2 appeared at bayern.de (2 only), freenet.de, internet.nl MX, sidn.nl (Microsoft MX; 2 and 3) |
| `--cidr` | `--cidr 127.0.0.1/32 --port 19443 --allow-private -p` | modern | 127.0.0.1 scanned |  | verified |
| `--asn` | not run |  | expanding a real AS scans third-party hosts |  | not verified here: no AS whose hosts we may scan; RIPEstat expansion is covered by unit tests only |
| `--port` | `127.0.0.1 --port 19443 --tls12` | modern | TLS 1.2 Y on 19443 | server port | verified |
| `--ip` | `localhost:19443 --ip 127.0.0.1 --tls12` | modern | scanned via 127.0.0.1; `--ip 999.1.1.1` -> `Invalid IP override` |  | verified |
| `-4` / `-6` | `localhost:19448 -4` / `-6` | https-logger | logger saw peers only 127.0.0.1 / only ::1; `-4 -6` -> clear error | lab peer log | verified |
| `--allow-private` | `127.0.0.1:19443 --tls12` with and without | modern | refused without (`use --allow-private or an explicit --allow-cidr`), scans with |  | verified |
| `--allow-cidr` | `--allow-cidr 127.0.0.0/8` / `10.0.0.0/8` | modern | allowed / refused with SSRF message |  | verified |
| `--test-all-ips` | `localhost:19448 --test-all-ips --tls12` | https-logger | 6 connections to each of 127.0.0.1 and ::1 | lab peer log | verified |
| `--first-ip-only` | `localhost:19448 --first-ip-only --tls12` | https-logger | 6 connections to ::1, 1 to 127.0.0.1 | lab peer log | verified (note): one reachability connection still reaches the second address; when the first address accepts no TCP connection the scan is refused even if a later one answers (regression test `first_ip_only_refuses_a_dead_first_address_while_a_later_one_answers`); live `cloudflare.com --first-ip-only --tls12 --tls13` unaffected (IPv6 family dropped, first IPv4 scanned, TLS 1.2/1.3 found) |
| `--scan-all-ips` | `localhost:19443 --scan-all-ips --allow-private --tls12` | modern | both 127.0.0.1 and ::1 listed, anycast NO |  | fixed in 95f412f8 |
| `--json-multi-ip` | `localhost:19443 -p --test-all-ips --json-multi-ip mip.json` | modern | JSON written; without `--test-all-ips` -> `--json-multi-ip requires --test-all-ips` | `json.load` | verified |
| `--resolvers` | `github.com --tls12 --resolvers 1.1.1.1` / `192.0.2.1` | github.com | resolves via 1.1.1.1; unreachable resolver -> exit 1 |  | verified (note): the DNS failure is reported only as `error_code="other"` in the log, no human message |
| `--proxy` | `127.0.0.1:19448 --tls12 --proxy 127.0.0.1:19480` | https-logger | proxy logged 5 `CONNECT 127.0.0.1:19448` tunnels, scan succeeded | proxy log | verified |
| `--proxy` + `--sni-name` (headers) | `--headers --proxy 127.0.0.1:18480 --sni-name www.cloudflare.com --ip 104.16.133.229 cloudflare.com` | cloudflare.com via local CONNECT proxy | proxy logged `CONNECT 104.16.133.229:443 HTTP/1.1`; header result 403, `Server: cloudflare`, same header set as the direct `--sni-name www.cloudflare.com` run (plus HTTP/1.1 `connection`); loopback test asserts SNI and `Host: vhost.sni.test:<port>` inside the tunnel | proxy log, direct-run diff, unit test | verified after fix |
| `--proxy socks5://` / `socks5h://` (TLS scan) | `--proxy 'socks5://alice:s3cr%3Aet@127.0.0.1:19681' --ip 104.16.133.229 -p --headers cloudflare.com`; same with `socks5h://127.0.0.1:19682` | cloudflare.com via local Python RFC 1928/1929 proxy | socks5: proxy logged 22x `auth ok` + `CONNECT atyp=1 104.16.133.229:443`, password absent from output; socks5h: 22x `CONNECT atyp=3 cloudflare.com:443` (the `--ip` pin was ignored; fixed in 0bd8fb0e, socks5h now asks for the pinned address, atyp=1, and `-4`/`-6`/`--resolvers` without `--ip` are refused); protocols/heartbeat identical to the direct run, headers 301 `Server: cloudflare` through the tunnel; loopback integration test (tests/socks5_proxy_scan.rs) asserts every connection goes through the proxy, by IP or by name; `--ssl-native` under SOCKS fails with "skipped under a SOCKS5 proxy" | proxy log, direct-run diff, tests | verified |
| `--sni-name` | `127.0.0.1:19448 --tls12 --sni-name custom.sni.test` | https-logger | every ClientHello carried SNI `custom.sni.test`; with `-B` the three BREACH probes also carried SNI `vhost.sni.test` and `Host: vhost.sni.test`; with `--headers --sni-name vhost.sni.test` the header request carried SNI `vhost.sni.test` and `Host: vhost.sni.test:<port>` (without the option: no SNI, `Host: 127.0.0.1:<port>`) | lab SNI log | verified (BREACH and the HTTP header phase verified after fix: both used the target hostname until then) |
| `--random-sni` | `127.0.0.1:19448 --tls12 --random-sni` | https-logger | random SNI `1tp24e4i9g.9ktyrg7dr62.cc` | lab SNI log | verified |
| `--reverse-ptr-sni` | `127.0.0.1:19448 --tls12 --reverse-ptr-sni` | https-logger | no SNI sent (PTR of 127.0.0.1 is `localhost`) | lab SNI log | verified (note): only a loopback PTR was available |
| `-V, --version` | `-V` |  | `CipherRun v0.5.0` | Cargo.toml | verified |
| `-h, --help` | `--help` and each subcommand `--help` |  | full option list |  | verified |

## Matrix: STARTTLS and application protocols

Each row ran `--tls12` against the mock; verdict requires `TLS 1.2 Y` and the mock's log showing the correct upgrade dialogue.

| Flag | Invocation | Target | Observed | Verdict |
|---|---|---|---|---|
| `-t, --starttls` | `-t smtp` | SMTP 19525 | EHLO, STARTTLS, TLS 1.2 Y; `-t gopher` -> `Unsupported STARTTLS protocol specified.` | verified |
| `--starttls-smtp` | `--starttls-smtp` | SMTP 19525 | TLS 1.2 Y | verified |
| `--starttls-imap` |  | IMAP 19143 | tagged STARTTLS, TLS 1.2 Y | verified |
| `--starttls-pop3` |  | POP3 19110 | STLS, TLS 1.2 Y | verified |
| `--starttls-ftp` |  | FTP 19021 | AUTH TLS, TLS 1.2 Y | verified |
| `--starttls-ldap` |  | LDAP 19389 | ExtendedRequest 1.3.6.1.4.1.1466.20037, TLS 1.2 Y | verified |
| `--starttls-xmpp` | `--starttls-xmpp --xmpphost chat.example` | XMPP 19222 | stream header `to='chat.example'`, `jabber:client`, TLS 1.2 Y | verified |
| `--xmpp-server` | `--xmpp-server --xmpphost s2s.example` | XMPP 19269 | `jabber:server`, `to='s2s.example'` | verified |
| `--xmpphost` | (both rows above) |  | `to=` attribute matched the flag | verified |
| `--starttls-psql` |  | PostgreSQL 19432 | SSLRequest `00000008 04d2162f`, TLS 1.2 Y | verified |
| `--starttls-mysql` |  | MySQL 19306 | 32-byte SSL request after greeting, TLS 1.2 Y | verified |
| `--starttls-irc` |  | IRC 19667 | `CAP LS`, `STARTTLS` -> 670, TLS 1.2 Y | verified |
| `--nntp` |  | NNTP 19119 | STARTTLS -> 382, TLS 1.2 Y | verified |
| `--sieve` |  | ManageSieve 19419 | STARTTLS -> OK, TLS 1.2 Y | verified |
| `--lmtp` |  | LMTP 19524 | LHLO, STARTTLS, TLS 1.2 Y | verified |
| `--rdp` | `--rdp` | RDP 19339 | X.224 CR with RDP_NEG_REQ, TLS 1.2 Y | verified (mock X.224 responder, not a Windows RDP server) |
| `--starttls-only` | `-t smtp --starttls-only` | SMTP 19525 | `{"protocol":"SMTP","port":19525,"starttls_supported":true,"error":null}` | verified |
| `--starttls-injection` | `-t smtp --starttls-injection` | SMTP 19525 | StarttlsInjection not vulnerable (mock discards pipelined plaintext) | verified |
| conflicting STARTTLS flags | `--starttls-smtp --starttls-imap` |  | `Cannot combine multiple STARTTLS protocol options.` | verified |

## Matrix: protocol and cipher selection

| Flag | Invocation | Target | Observed | Reference | Verdict |
|---|---|---|---|---|---|
| `-p, --protocols` | `-p` | legacy | SSLv2, SSLv3, TLS 1.0, 1.1, 1.2 Y; TLS 1.3 X | `sslscan`: identical | verified |
| `--ssl2` | `--ssl2` | legacy | only SSLv2 row, Y | sslscan | verified |
| `--ssl3` | `--ssl3` | legacy | only SSLv3, Y | sslscan | verified |
| `--tls10` | `--tls10` | legacy | only TLS 1.0, Y | sslscan | verified |
| `--tls11` | `--tls11` | legacy | only TLS 1.1, Y | sslscan | verified |
| `--tls12` | `--tls12` | legacy | only TLS 1.2, Y | sslscan | verified |
| `--tls13` | `--tls13` | legacy / modern | X / Y | sslscan | verified |
| `--tlsall` | `--tlsall` | legacy | TLS rows only, no SSLv2/SSLv3 |  | verified |
| `-e, --each-cipher` | `--tls12 -e` | legacy | per-cipher list incl. `DES-CBC3-SHA`, `EXP-*`, `RC4-MD5` | openssl 1.0.2 cipher list | verified |
| `-E, --cipher-per-proto` | `-E` | legacy | per-protocol strength distribution (SSLv3: 44 ciphers, 4 NULL, 7 EXPORT) |  | verified (note): summary only, no suite names |
| `-s, --std` | `-s` | legacy | NULL/EXPORT categories reported |  | verified |
| `-F, --fs` | `-F` | legacy | forward-secrecy section |  | verified |
| `-S, --server-defaults` | `-S` | modern | per-protocol server preference section (`Client chooses cipher order`) | `s_server` default (no server preference) | verified (note): unlike testssl.sh `-S` it shows no certificate block |
| `-P, --server-preference` | `-P` | modern | `Client chooses cipher order` | `s_server` without `-serverpref` | verified |
| `--show-sigs` | `--show-sigs` | modern | RSA-PSS / PKCS#1 signature algorithms |  | verified |
| `--show-groups` | `--show-groups` | modern | X25519 etc. | `openssl s_client -groups` | verified |
| `--no-groups` | `-S --no-groups` | modern | ran, no group enumeration |  | verified |
| `--show-client-cas` | `--show-client-cas --mtls cli-combined.pem` | mtls | `H Test CA` listed | `-CAfile ca.pem` on server | verified |
| `--show-certificates` | `-S --show-certificates` | modern | full chain shown |  | verified |
| `--pq-readiness` | `--pq-readiness` | modern | quantum-readiness section, incl. `Large ClientHello (PQ key share) tolerance` (baseline / 1800 B one record / two records); live: crypto.cloudflare.com, google.com, github.com `tolerant` |  | verified |
| `--pq-readiness` (ClientHello tolerance, multi-IP) | `cloudflare.com --pq-readiness --json f`; `google.com --pq-readiness`; `cloudflare.com --pq-readiness --first-ip-only` | live, multi-IP | every scanned address probed by its own per-address scan and merged: cloudflare 2/2 IPv4 `tolerant` (IPv6 family unreachable here, dropped), google 6/6 `tolerant`, one line per address, JSON `client_hello_tolerance.addresses[]` sorted by address with 3 probes each, `pqc.client_hello_tolerance.merged` event; `--first-ip-only` shows the single `Address:` and its 3 probes | unit test with two local servers (one resets large hellos) through `conservative_advanced_results`: fleet `intolerant`, bad address named, -20 applied once | verified |
| `--pq-readiness` (server group preference) | `cloudflare.com --pq-readiness --show-groups --resolvers 1.1.1.1 --first-ip-only` (also google.com, microsoft.com, apple.com, facebook.com, github.com, amazon.com, wikipedia.org; cloudflare.com without `--first-ip-only`) | live | `server_group_preference` (profile `classical-first`): cloudflare, google, apple, facebook `insists_on_pq` (HelloRetryRequest to X25519MLKEM768); github, amazon `classical_only`; microsoft (no x25519) probed with profile `classical-first-secp256r1` -> ServerHello secp256r1 (P-256), `follows_client` + recommendation (2026-12-22; `openssl s_client -groups P-256:X25519MLKEM768` also gets P-256, `-groups SecP256r1MLKEM768:P-256` gets the hybrid); wikipedia `follows_client` (ServerHello x25519, recommendation added); cloudflare 2/2 IPv4 addresses `insists_on_pq`, one line each | almond.org/pqc: same five "Server insists on PQ" (microsoft is an almond-side overclaim, see the P-256-first check), wikipedia.org "Follows the client"; local OpenSSL 3.6 servers (`X25519MLKEM768 / X25519` -> HRR, `X25519:X25519MLKEM768` -> x25519; P-256 first: `SecP256r1MLKEM768 / P-256` -> HRR, `P-256:SecP256r1MLKEM768:X25519MLKEM768` -> P-256; P-384/P-521/X448-only servers accept the fallback key shares) in unit and integration tests (`tests/pqc_server_group_preference.rs`) | verified |
| `--pq-readiness` (DNSSEC) | `cloudflare.com --pq-readiness --resolvers 1.1.1.1`; `verisign.com ...`; `github.com --pq-readiness` | live | cloudflare `signed`/`secure`, alg 13, KSK 2371 + ZSK 34505 (P-256); verisign alg 8, KSK 2048 + ZSK 1024 bits (short-RSA finding); github `unsigned` | `dig DNSKEY` / `dig DS` | verified (note): through a DNSSEC-stripping hotspot resolver the verdict is `indeterminate` (the root zone fails too), not `bogus` |
| `--pq-readiness` (ML-DSA chain projection) | `github.com`, `cloudflare.com`, `www.microsoft.com --pq-readiness --json` | public | auth bytes (TLS 1.3 Certificate + CertificateVerify) 2828 -> 18290 B (+547%), 2661 -> 17072 B (+542%), 6166 -> 19964 B (+224%); all three cross the TCP initcwnd (14,600 B) only when projected; microsoft already exceeds the QUIC 3,600 B limit today, github/cloudflare only when projected; cross-signed roots (Sectigo E46, GTS R4, Microsoft RSA Root G2) projected at their cross-signer's level | github leaf 1016 -> 4613 B recomputed by hand from SPKI/AlgorithmIdentifier/BIT STRING sizes | verified |
| `--discover-hosts` | `--discover-hosts --discover-limit 6 github.com` | live | sibling table: f.cloud.github.com yes X25519MLKEM768, gist/www/pkg/garage no x25519, smtp unreachable; crt.sh 502 on cloudflare.com reported as `ct unavailable`; Dec 21 re-run with CT = crt.sh + Cert Spotter: github.com `ct 48 (ct_crtsh ok, ct_certspotter ok)` (crt.sh 15 in-scope names, Cert Spotter 48), ducky.github.com yes X25519MLKEM768; cloudflare.com `ct 221 (ct_crtsh ok, ct_certspotter unavailable)` (Cert Spotter answered 504, confirmed with curl), ai/aig/aim/ns yes; JSON `ct_providers` matches; scope from the PSL (unit-tested co.uk, com.au, github.io, herokuapp.com, IDN, unknown TLD) | `openssl s_client -groups X25519MLKEM768` (f.cloud negotiates it, gist alert 40); `curl api.certspotter.com/v1/issuances` | verified |
| `--discover-limit` | `--discover-hosts --discover-limit 6` | live | 6 hosts checked, `(truncated by limit)`; 0 and use without `--discover-hosts` rejected |  | verified |
| `--show-ciphers` | `--show-ciphers` |  | >100 suites listed, exit 0 |  | verified |
| `--local` | `--local` |  | local OpenSSL ciphers listed |  | verified |
| `--no-ciphersuites` | `--no-ciphersuites` | modern | protocols reported, no cipher phase |  | verified |
| `--no-cipher-details` | `-E --no-cipher-details` | legacy | ran, EC/DH details suppressed |  | verified |
| `--iana-names` | `--tls12 -e --iana-names` | legacy | `TLS_RSA_WITH_3DES_EDE_CBC_SHA` instead of `DES-CBC3-SHA` | IANA registry | verified (note): no effect with `-E`, which prints no names |
| `--show-cipher-ids` | `--tls12 -e --show-cipher-ids` | legacy | `DES-CBC3-SHA (0x000a)` | IANA 0x000A | verified |
| `--show-times` | `-p --show-times` | modern | handshake times in ms |  | verified |
| `-c, --client-simulation` | `-c` | modern | browser simulations listed |  | verified |
| `--headers` | `--headers` | https-logger | HSTS, X-Frame-Options, nosniff reported | server's response headers | verified |
| `--ocsp` | `--ocsp -S` | github.com | OCSP stapling status shown |  | verified |
| `--quic` | `google.com:443 --quic`, `cloudflare.com:443 --quic` | google.com, cloudflare.com | `QUIC Y Supported` on both (JSON `QUIC supported=true inconclusive=false`) | raw UDP probe (Python): Version Negotiation reply from both hosts to a 1200-byte Initial with reserved version 0x1a2a3a4a; no reply to version 0 or to an unpadded datagram | verified after fix: the probe used version 0 and a 22-byte datagram, which real servers drop (RFC 9000 §6.1, §14.1); it now sends a padded unknown-version Initial. Multi-address hosts (cloudflare.com) also lost the QUIC row in multi-IP aggregation and showed never-tested TLS versions as Inconclusive; aggregation now reports only tested protocols, QUIC included. The terminal also printed `QUIC Heartbeat Extension: Inconclusive`; RFC 6520 heartbeat, RFC 5746 renegotiation and TCP session resumption do not apply to QUIC, so QUIC (like SSLv2) now has no feature row in terminal/XML and `-` cells in HTML (JSON keeps `null`). `TLS 1.3 Heartbeat Extension: Inconclusive` stays: RFC 8446 §4.2 still allows heartbeat in EncryptedExtensions, which the plaintext ServerHello probe cannot read |
| `--ech` | `crypto.cloudflare.com:443 --ech`, `cloudflare.com:443 --ech` | crypto.cloudflare.com, cloudflare.com | crypto.cloudflare.com and defo.ie: ECH `Accepted` (config ID, X25519, HKDF-SHA256/AES-128-GCM, public names cloudflare-ech.com and cover.defo.ie); cloudflare.com and github.com: `Not published`; TLS 1.3 `Supported` on all four | `dig TYPE65`: crypto.cloudflare.com and defo.ie publish an `ech` SvcParam, cloudflare.com and github.com publish none | verified: `--ech` has its own section and `ech` JSON field; the TLS 1.3 row is unaffected. A stale config offered to crypto.cloudflare.com gets `retry_configs` and is reported `accepted_after_retry` |
| `-9, --full` | `-9 --json` | legacy | 25 vulnerability results, all sections |  | verified |
| `-a, --all` | default / `--all=false` | modern | default runs baseline; `--all=false` alone -> `Scan request must enable at least one effective scan phase.` |  | verified |
| `--fast` | `--fast --json` | legacy | protocols+ciphers+cert, no vulnerability phase, faster than `-9` (102 s vs 130 s) |  | verified |
| `--profile` | `safe` / `standard` / `aggressive` | modern | safe: protocols+cert only; standard: +ciphers/fingerprints/rating; aggressive: +25 vulnerability checks; `nope` -> possible values |  | verified; error text fixed in e9654126/94d0943b |
| `--pre-handshake` | `--pre-handshake --tls10` | legacy | TLS 1.0 Y | sslscan | verified |
| `--probe-status` | `--probe-status -p` | modern | `Probe Status: ✓ 127.0.0.1:19443 (connected in 0ms)` |  | verified |

## Matrix: vulnerability checks (legacy server unless noted)

Each flag was run alone with `--json`; the verdict column compares with the server's known configuration (OpenSSL 1.0.2k, SSLv2/v3, EXPORT, RC4, 3DES, zlib, DH 1024, TLS_FALLBACK_SCSV supported, secure renegotiation).

| Flag | Result | Expected / reference | Verdict |
|---|---|---|---|
| `-U, --vulnerable` | 25 checks |  | verified |
| `-H, --heartbleed` | not vulnerable | 1.0.2k is patched | verified |
| `-I, --ccs` | not vulnerable | patched | verified |
| `-T, --ticketbleed` | not vulnerable | not F5 | verified |
| `--robot` | not vulnerable |  | verified |
| `-R, --renegotiation` | not vulnerable | secure renegotiation | verified |
| `-C, --crime` | VULNERABLE (TLS compression) | `openssl102 s_client`: `Compression: 1 (zlib compression)` | verified |
| `-B, --breach` | not observed: compression on but no dynamic content | https-logger (gzip on request, static body); all three probe requests carried `Accept-Encoding: gzip, deflate`; with `--user-agent cr-live-ua --reqheader "X-Live: 1" --basicauth u:p` each carried `User-Agent: cr-live-ua`, `X-Live: 1`, `Authorization: Basic dTpw` | verified after fix: the BREACH probes now send `--user-agent`, `--reqheader` and `--basicauth` like the HTTP header phase (default `User-Agent: Mozilla/5.0` otherwise). With `--sni-name vhost.sni.test` against `127.0.0.1` every probe sent SNI `vhost.sni.test` and `Host: vhost.sni.test` (verified after fix; previously SNI was omitted and `Host: 127.0.0.1` sent) |
| `-O, --poodle` | POODLE VULNERABLE (SSLv3 CBC); Zombie/Golden/Sleeping not; OpenSSL 0-length inconclusive | SSLv3 offered | verified |
| `-Z, --tls-fallback` | not vulnerable | SCSV supported by 1.0.2k | verified |
| `-W, --sweet32` | VULNERABLE | 3DES offered | verified |
| `-A, --beast` | VULNERABLE | CBC in TLS 1.0 | verified |
| `-L, --lucky13` | reported vulnerable, severity Low, text says timing cannot be confirmed remotely | CBC suites offered | verified (note): CBC-class finding, not a timing confirmation |
| `--freak` | VULNERABLE | EXPORT RSA offered | verified |
| `-J, --logjam` | VULNERABLE | EXPORT DHE offered | verified |
| `-D, --drown` | VULNERABLE | SSLv2 offered | verified |
| `--early-data` | not vulnerable | no TLS 1.3 | verified |
| `--grease` | tolerant |  | verified |
| `--no-fallback`, `--no-heartbleed`, `--no-renegotiation`, `--no-compression` | `-U` with all four: 21 checks instead of 25, the four are absent |  | verified |
| `--fail-on` | `-p -W --fail-on medium` on legacy -> exit 2; `--fail-on high` on modern -> exit 0; `extreme` -> possible values |  | verified; error text fixed in e9654126 |

## Matrix: certificates, trust and revocation

| Flag | Invocation | Target | Observed | Verdict |
|---|---|---|---|---|
| `--no-check-certificate` | `--no-check-certificate --json` vs without | expired | grade A/92 vs T/0; certificate issues still listed | verified |
| `--add-ca` | `--add-ca ca.pem --json` / `-S --add-ca ca.pem` | modern | baseline scan: grade T without, A with `--add-ca ca.pem` (the private CA becomes a trust anchor); with `-S` alone it is rejected because no certificate phase runs | verified (note): accepted only with a certificate phase, otherwise `--add-ca requires a scan that runs certificate analysis.` |
| `--phone-out` | `--phone-out --show-certificates --json` | github.com | OCSP/CRL revocation fetched, not revoked | verified; a scan without the certificate phase (`-p`, `-S`) refuses it since e3a03866 (no lookup ran) |
| `--hardfail` | `--phone-out --hardfail --show-certificates` | github.com | succeeds (with `-S` the pair is now refused, e3a03866); `--hardfail` alone -> `Cannot use --hardfail without --phone-out.` | verified |
| `--disable-rating` | `--disable-rating --json` | modern | no rating object in JSON | verified |
| `--mtls` | `--tls12 --mtls cli-combined.pem` | mtls | TLS 1.2 Y (handshake requires the client cert) | verified |
| `--certs` + `--pk` | `--certs cli.pem --pk cli.key` | mtls | TLS 1.2 Y | verified |
| `--pkpass` | `--pk cli-enc.key --pkpass s3cret` / `wrong` | mtls | Y / `mTLS configuration error: Failed to decrypt private key` | verified; message fixed in 94d0943b |

## Matrix: HTTP request options (https-logger)

| Flag | Observed in server log | Verdict |
|---|---|---|
| `--user-agent HTestUA/1.0` | `user-agent: HTestUA/1.0` | verified |
| `--reqheader` (twice) | `x-htest: one`, `x-htest2: two` | verified |
| `--basicauth hu:hp` | `authorization: Basic aHU6aHA=` | verified |
| `--assume-http` | HTTP request sent with `--tls12` only | verified |
| `--hsts-preload` | github.com: `Preload list (github.com): preloaded`; JSON/XML/CSV/HTML carry the status | verified |
| `--sneaky` | `user-agent: Mozilla/5.0 (X11; Linux x86_64; rv:94.0) ...` | verified |

## Matrix: pacing, timeouts and retries

Connection timestamps from the https-logger, `-e --tls12` (363 probe connections):

| Flag | Observed | Verdict |
|---|---|---|
| (baseline) | 0.07 s |  |
| `--sleep 100` | 3.8 s (10 concurrent workers x 100 ms) | verified |
| `--delay 200ms` | 7.4 s; `--delay abc` -> `Invalid --delay value` | verified |
| `--ids-friendly` | 36.2 s | verified |
| `--max-concurrent-ciphers 1` | 0.22 s; `0` -> `must be greater than 0` | verified |
| `--max-concurrent-vuln-tests 1` | `-U` against a single-threaded OpenSSL 1.0.1f `s_server`: only the Lucky13 class verdict stays inconclusive instead of 6-8 checks when all tests ran at once (CRIME, CVE-2016-2107, Ticketbleed, ROBOT, Winshock, BREACH), same verdicts as each check run alone, 16-18 s as before; default 5 likewise; github.com `-U` 40 s at the default (41 s before), 61-71 s at 1; `0` -> `must be greater than 0` | verified |
| `--parallel`, `--max-parallel` | `-f targets.txt --parallel --max-parallel 2 -p`: 3 targets scanned; `--max-parallel 50` -> `must not exceed 20` | verified |
| `--socket-timeout 3` | normal scan succeeds | verified |
| `--connect-timeout` | `192.0.2.1:443 --connect-timeout 2` refused as reserved before connecting; with `--allow-private` it bounds the single TCP reachability connect and the scan stops with `Error: cannot connect to 192.0.2.1:443 (connection timed out)`, exit 1; with `--resolvers 192.0.2.1` the lookup gave up after ~5 s | verified |
| `--max-retries`, `--retry-backoff`, `--max-backoff`, `--no-retry` | against a closed port all return at once | verified (note): refused connections are permanent by design and not retried; no transient-failure target was available to time the backoff |

## Matrix: fingerprints and hello export (modern)

| Flag | Observed | Verdict |
|---|---|---|
| `--ja3` | JA3 hash printed; `--ja3=false` (with the others false) removes it | verified |
| `--ja3s` | `JA3S Hash: f4febc55ea12b31ae17cfb7e614afda8` | verified |
| `--jarm` | JARM printed | verified |
| `--client-hello` | `client_hello_raw` in JSON | fixed in f032c831: with `-p` it was `null` (no JA3 capture) and without a JSON report the flag did nothing; it now forces the capture and needs `--json`/`--json-multi-ip`/`-o` |
| `--server-hello` | `server_hello_raw` in JSON | fixed in f032c831 (as `--client-hello`) |
| `--export-hello hex/base64/hexdump/binary` | `127.0.0.1_19443.{client,server}_hello.{hex,b64,hexdump.txt,bin}` written; binary ServerHello starts `03 03` (TLS 1.2 legacy_version); `foo` -> clear error | verified |
| `--ja3-db`, `--ja3s-db`, `--jarm-db` | repo's `data/*_signatures.json` loaded; missing file -> `Invalid JA3 database: ... No such file` | verified |

## Matrix: output

| Flag | Observed | Check | Verdict |
|---|---|---|---|
| `--json` | single-line JSON | `json.load` | verified |
| `--json-pretty` | multi-line JSON | `json.load` | verified |
| `--csv` | CSV written | header row | verified |
| `--append` | second scan appended to the same CSV; with `--overwrite` -> `Cannot combine --append with --overwrite` |  | verified |
| `--overwrite` | existing file replaced; without it -> `Refusing to overwrite existing file ...` |  | verified |
| `--html` | `<html` document |  | verified |
| `--xml` | well-formed XML; `github.com -p --xml` lists SSLv2/SSLv3/TLS 1.0/TLS 1.1 as not supported with no feature fields, TLS 1.2 with renegotiation/resumption/heartbeat statuses, TLS 1.3 without `secure_renegotiation` (TLS 1.3 removed renegotiation, RFC 8446 §4.1.2; HTML shows `-`) | `xml.dom.minidom`; HTML `-` cells for the same rows | verified after fix: refused protocols carried `<heartbeat_enabled_status>inconclusive</...>` (and renegotiation/resumption) although those features are only probed on offered protocols; XML now omits them, matching HTML and the terminal. Also verified after fix: `cloudflare.com --pq-readiness --show-groups --xml out.xml` had no group or PQC data although terminal and JSON did; it now carries `<key_exchange_groups>` (17 groups, X25519MLKEM768 supported) and `<pqc_readiness>` (score 30, level Partial, HNDL true, ClientHello tolerance `tolerant`, ML-DSA projection 2661 -> 17072 B, DNSSEC alg 13), element names and values mirroring the JSON fields; minidom parses it. CSV and HTML still omit groups/PQC |
| `--sarif` | `version: 2.1.0` |  | verified |
| `--junit` | well-formed `<testsuite>` |  | verified |
| `-o, --output-all` | `all.{json,csv,html,xml,sarif,junit.xml}` |  | verified |
| `--outprefix` | `pfx_a2.json`; a path prefix -> `--outprefix must be a filename prefix, not a path` |  | verified |
| `--baseline` | same target: `No scan drift detected`; different target -> `Cannot compare different targets` |  | verified |
| `-q, --quiet` | prints only requested reports (alone: nothing); with `--compliance-format json` stdout is pure JSON |  | verified; `--help` text ("no banner") corrected in 1ab72baf |
| `--wide` | wider dividers |  | verified |
| `-v, --verbose` | `-vvv`: 44 stderr lines vs 31 |  | verified |
| `--color` | `--color 3` with `CLICOLOR_FORCE=1`: ANSI codes; `--color 0`: none |  | verified; protocol colours fixed in a20167b2 |
| `--no-colour`, `--no-color` | no ANSI codes even with `--color 3` |  | verified |
| `--colorblind` | section headers blue instead of cyan |  | verified (note): status colours stay red/green |
| `--logfile` | daily file under `.cr.log.d/` with the run's events | README logging section | verified |
| `--warnings off/batch` | accepted; `bogus` -> clear error |  | verified |
| `--hints` | `Hint: Disable 3DES ...` under SWEET32 |  | verified |
| `--dns` | `localhost:19443 --dns`: certificate names only |  | fixed in 55ba0225: `-f --dns` printed the mass summary (flag ignored) and `-p --dns` nothing; now refused in summary modes and runs the certificate phase |
| `--response-only` | `--dns --response-only` |  | verified (note): same output as `--dns` here; refused with `--mx`/mass/`--scan-all-ips` since 55ba0225 |
| `-x, --expired` | `-f targets.txt -x`: only 127.0.0.1:19446 (expired) |  | verified; outside mass scans refused since 340a34cb (was ignored) |
| `--self-signed` | `--self-signed`: 19443, 19446, 19447 listed |  | verified (note): also matches CA-signed leaves whose chain ends in an untrusted self-signed root (19443, 19446), because the validator reports such chains as `SelfSigned`. Left open |
| `-m, --mismatched` | `-m`: only 19446 (`wrong.example` cert) |  | verified |
| `-r, --revoked` | `-r`: no target listed (none revoked) |  | verified |
| `-u, --untrusted` | `-u`: all three listed (private CA, expired, self-signed are all untrusted) |  | verified |

## Matrix: compliance and policy (legacy)

| Flag | Observed | Verdict |
|---|---|---|
| `--list-compliance` | 9 frameworks with rule-pack hashes | verified |
| `--compliance pci-dss-v4` | failures listed, exit 3 | verified; unknown ID fixed in 360a4475 |
| `--compliance-format json/csv/html` | JSON (pure with `-q`), CSV, HTML | verified (note): without `-q` the scan progress lines precede the report on stdout |
| `--severity critical` | filtered report | verified |
| `--policy` | `examples/policies/base-security.yaml` evaluated, violations listed | verified; missing file explained (94d0943b) |
| `--enforce` / `--fail-on-policy` | exit 3 on violations (exit 0 without) | verified |
| `--policy-format json/csv` | JSON/CSV report after the progress lines | verified (note): as for compliance |

## Matrix: database (SQLite)

| Flag | Observed | Verdict |
|---|---|---|
| `--db-config-example` | example TOML written | verified |
| `--db-init` | database created, migrations run | verified |
| `--db-config` + `--store` | three scans stored | verified; `--store` alone fixed in 8dfde8ee |
| `--history` | both stored scans of 127.0.0.1:19443 | verified |
| `--history-limit 1` | one row | verified |
| `--compare 1:3` | side-by-side comparison | verified |
| `--changes` | change report for the last N days | verified; a scan without cipher (or protocol) data, such as `-p` next to `-e`, is not diffed for that data, so no false cipher changes; nor is a protocol inconclusive in either scan, a cipher list with failed probes, or a vulnerability check either scan did not settle (not run, inconclusive) |
| `--trends` | trend report | verified; a scan whose TLS 1.3/1.2 test was inconclusive is no adoption data point for that version |
| `--dashboard` | dashboard JSON | verified |
| `--cleanup-days 1` | `Deleted 0 old scan(s)` | verified |

## Matrix: monitoring and alerts

| Flag | Observed | Verdict |
|---|---|---|
| `--test-alert --monitor-config` | webhook received a well-formed test alert | verified |
| `--monitor` | daemon starts, schedules, stops on SIGTERM; with no config and no domains it runs idle (logs `domains=0`) | verified (note) |
| `--monitor-config` | channels and interval loaded | verified |
| `--monitor-domain 127.0.0.1:19447 --allow-private` | certificate fetched from a local `openssl s_server` (event `monitor.domain_scan.completed`, expiry warning for its 2-day certificate); without `--allow-private` the target is still refused with a ScanFailure alert | verified after fix: the daemon now applies `--allow-private` and `--allow-cidr` like a scan |
| `--monitor-domains` | both file entries scheduled | verified |

## Matrix: REST API and worker

| Flag | Observed | Verdict |
|---|---|---|
| `--api-config-example` | TOML plus a bootstrap API key file | verified |
| `--serve --api-config` | `/api/v1/health` 200, unauthenticated `/api/v1/stats` 401, authenticated scan of github.com completed | verified |
| `--api-host`, `--api-port` | listening on `127.0.0.1:19801` | verified |
| `--api-max-concurrent 2` | `scan_executor.started concurrency=2` | verified |
| `--api-swagger` | WARN `api.swagger.unavailable reason=feature_disabled`; docs 404 | verified (note): the release build lacks the `swagger` feature, as documented |
| `--worker` | requires `--api-config`; with a database-backed config it connects, runs migrations, drains on SIGTERM | verified |

## Matrix: Certificate Transparency (public logs, ~30 s runs)

| Flag | Observed | Verdict |
|---|---|---|
| `--ct-logs` | certificates streamed with periodic statistics; iPAddress SANs in `ip_addresses` / `IP SANs:` | verified; fixed: only dNSName SANs were kept, so Let's Encrypt IP-address certificates (no CN) streamed with no identity. Nimbus2027 entry 1760335269 (the 1.1.1.1 certificate) now lists `1.1.1.1` and `2606:4700:4700::1111` (IPv6 compressed), and a 25 s run showed 18 Let's Encrypt `YE1`/`YR1` entries naming only IP addresses |
| `--ct-json` | one JSON entry per line | fixed in afadf94f (4473 lines, all JSON; statistics on stderr) |
| `--ct-silent` | entries only, no statistics block | verified |
| `--ct-beginning` | entries start at index 0 | verified |
| `--ct-batch-size` | 3/5 accepted; 5000 -> `must be between 1 and 1000` | verified |
| `--ct-poll-interval` | 5 s accepted | verified |
| `--ct-index` | `garbage` rejected with exit 1; `<log ID>=N` for a live log | verified: log IDs are base64 ending in `=`, so the index follows the last `=` (`yzj3...WOc==5` failed with "Invalid index value ... =5" before); a source that names no usable log is rejected instead of being ignored |
| `--ct-monitor-config` | missing file now explained | verified (error path only) |

## Matrix: OpenSSL integration

| Flag | Observed | Verdict |
|---|---|---|
| `--openssl`, `--openssl-timeout`, `--ssl-native` | `--openssl .../openssl@3.5/bin/openssl --openssl-timeout 5 --ssl-native -p` -> `--ssl-native requires a scan that runs certificate analysis or --local.` | verified (note): `--ssl-native` needs a certificate phase or `--local`, and says so; `--openssl /nonexistent` gives the same validation error first |
| `--bugs` | `--bugs -p` on legacy: TLS 1.0 Y, results unchanged | verified |

## Matrix: subcommands

| Command / option | Observed | Verdict |
|---|---|---|
| `diff <PREVIOUS> <CURRENT>` | `diff a.json b.json` (two scans of modern): drift report | verified |
| `diff --json` | `diff --json` of scans of different targets -> `Cannot compare different targets` | verified |
| `schema` | JSON schema on stdout | verified |
| `schema -o` | schema file written, valid JSON | fixed in 50462b88: an existing file was replaced silently; now needs `--overwrite`, write errors name the file |
| `remediate --format nginx/apache/haproxy/envoy/caddy` | nginx output contains `ssl_protocols`; apache, haproxy, envoy, caddy all non-empty | verified |
| `remediate -o`, `--overwrite` | `-o ap.conf` written; second run without `--overwrite` refused; with `--overwrite` replaced | verified |
| `pqc --ssh` | `curve25519-sha256`, `diffie-hellman-group14-sha1` flagged, exit 1 on findings | verified |
| `pqc --vpn` | WireGuard detected, X25519 flagged | verified |
| `pqc --code` | Java `KeyPairGenerator.getInstance("RSA")` flagged | verified (note): Python `cryptography` RSA calls are not in the pattern set |
| `pqc` with no option | usage error on stderr `pqc: nothing to scan; select --ssh, --vpn, --code or --ssh-host`, exit 1 (was exit 0) | verified |
| `pqc --ssh-host` | `pqc --ssh-host github.com`: banner `SSH-2.0-f2a366d0`, PQ hybrid offered (`mlkem768x25519-sha256`, `sntrup761x25519-sha512[@openssh.com]`), preferred `mlkem768x25519-sha256`, HNDL `partial` (6 classical kex still offered), exit 1; `gitlab.com`: `SSH-2.0-GitLab-SSHD`, `mlkem768x25519-sha256` first, `partial`; `127.0.0.1` refused without `--allow-private`; `github.com:443` (TLS, not SSH) -> connection closed error | verified |
| `pqc --ssh-host` (every address) | `pqc --ssh-host bitbucket.org`: 3 IPv4 + 3 IPv6 addresses probed, all `conker_...` with `mlkem768x25519-sha256` first, HNDL `partial`; per-node banner comments differ but software/kex/host keys match, so `addresses_differ: false`, `failed_addresses: 0`. An earlier run from the same host had no IPv6 route: the 3 IPv6 addresses failed with `No route to host` (now listed as `family_unreachable` and not counted; covered by unit tests). `--allow-private pqc --ssh-host localhost --ssh-port P` with a fake SSH server on 127.0.0.1 only: `[::1]` refused -> `not probed`, counted, exit 1 (a refusal is not an unreachable family). `github.com` (one address): single probe, output unchanged | verified |
| `pqc --ssh-host` + `--proxy socks5://` / `socks5h://` | local Python RFC 1928/1929 proxy: `--proxy socks5://127.0.0.1:19580 pqc --ssh-host github.com` -> proxy logged `CONNECT atyp=1 140.82.121.4:22`, same banner/kex as direct, `partial`; `-4 --proxy socks5://... --ssh-host bitbucket.org` -> 3 tunnels, one per IPv4 address; `--proxy 'socks5h://alice:s3cr%3Aet@127.0.0.1:19581'` -> proxy saw `auth ok`, `CONNECT atyp=3 github.com:22`, address `github.com:22` + socks5h note; wrong password -> proxy `auth rejected`, exit 1, password absent from logs; `-4` with `socks5h://` -> refused (`-4/-6 cannot be enforced`); TLS scans now accept SOCKS5 (row `--proxy socks5://` above) | verified |
| `pqc --ssh-port` | `--ssh-host ssh.github.com --ssh-port 443`: SSH on 443 probed, same PQ kex list as port 22 | verified |
| `pqc --json` | `--json` with `--ssh-host`: `ssh_host` object with `banner`, `pq_hybrid_offered: true`, `preferred_kex`, `hndl_exposure: "partial"`, full lists; file-scan sections appear as `ssh_config`/`vpn_config`/`source_code` | verified |

## Open observations (not fixed here)

- `--colorblind` only changes header colours.
- `--self-signed` matches CA-signed leaves whose chain root is an untrusted self-signed CA.
- Certificate filters (`-x`, `-m`, ...) are silently ignored on a single-target scan.
- `utils::anycast::tests::resolver_logs_each_family_failure_and_continues` fails intermittently (seen 1 run in 3) and passes alone.
