<!-- CODEGRAPH_START -->
## CodeGraph

This project has a CodeGraph MCP server (`codegraph_*` tools) configured. CodeGraph is a tree-sitter-parsed knowledge graph of every symbol, edge, and file. Reads are sub-millisecond and return structural information grep cannot.

### When to prefer codegraph over native search

Use codegraph for **structural** questions — what calls what, what would break, where is X defined, what is X's signature. Use native grep/read only for **literal text** queries (string contents, comments, log messages) or after you already have a specific file open.

| Question | Tool |
|---|---|
| "Where is X defined?" / "Find symbol named X" | `codegraph_search` |
| "What calls function Y?" | `codegraph_callers` |
| "What does Y call?" | `codegraph_callees` |
| "How does X reach/become Y? / trace the flow from X to Y" | `codegraph_trace` (one call = the whole path, incl. callback/React/JSX dynamic hops) |
| "What would break if I changed Z?" | `codegraph_impact` |
| "Show me Y's signature / source / docstring" | `codegraph_node` |
| "Give me focused context for a task/area" | `codegraph_context` |
| "See several related symbols' source at once" | `codegraph_explore` |
| "What files exist under path/" | `codegraph_files` |
| "Is the index healthy?" | `codegraph_status` |

### Rules of thumb

- **Answer directly — don't delegate exploration.** For "how does X work" / architecture questions, answer with 2-3 codegraph calls: `codegraph_context` first, then ONE `codegraph_explore` for the source of the symbols it surfaces. For a specific **flow** ("how does X reach Y") start with `codegraph_trace` from→to — one call returns the whole path with dynamic hops bridged — then ONE `codegraph_explore` for the bodies; don't rebuild the path with `codegraph_search` + `codegraph_callers`. Codegraph IS the pre-built index, so spawning a separate file-reading sub-task/agent — or running a grep + read loop — repeats work codegraph already did and costs more for the same answer.
- **Trust codegraph results.** They come from a full AST parse. Do NOT re-verify them with grep — that's slower, less accurate, and wastes context.
- **Don't grep first** when looking up a symbol by name. `codegraph_search` is faster and returns kind + location + signature in one call.
- **Don't chain `codegraph_search` + `codegraph_node`** when you just want context — `codegraph_context` is one call.
- **Don't loop `codegraph_node` over many symbols** — one `codegraph_explore` call returns several symbols' source grouped in a single capped call, while each separate Read call re-reads the whole context and costs far more.
- **Index lag**: the file watcher debounces ~500ms behind writes; don't re-query immediately after editing a file in the same turn.

### If `.codegraph/` doesn't exist

The MCP server returns "not initialized." Ask the user: *"I notice this project doesn't have CodeGraph initialized. Want me to run `codegraph init -i` to build the index?"*
<!-- CODEGRAPH_END -->

@/Users/seifreed/.codex/RTK.md

## Fix what you find

When you notice something wrong while working (a bug, an inaccurate result, a misleading output, a flaky test, a stale doc, a gap a fix left behind), do not ask whether to fix it. Queue it and fix it in the same session, following the rules in this file: reproduce or confirm it first, add a regression test, keep coverage at 100%, and commit and push each fix separately. Report what you fixed afterwards. Ask first only when the fix needs a product decision with several valid outcomes, or an action that is destructive or outward-facing beyond pushing to `main`.

## Product decisions follow industry standards

When a fix has several valid outcomes, do not stop to ask: pick what the relevant standard or reference tool does (RFCs, NIST, SSL Labs, Mozilla Observatory, securityheaders.com, browsers, Kubernetes API conventions), research it in depth when unsure, implement it, and record the decision here with its source.

Recorded decisions:
- **HTTP security headers follow redirects.** Content headers (CSP, X-Frame-Options, Referrer-Policy, Permissions-Policy, COOP/COEP/CORP, X-Content-Type-Options) are graded on the final response after following redirects, like securityheaders.com and Mozilla Observatory. HSTS is judged on the first HTTPS response of the scanned host itself (RFC 6797 §8.1, hstspreload.org rules), and the redirect chain is reported.
- **API unknown request fields: warn by default, strict on request.** Follows Kubernetes server-side field validation: unknown fields are accepted but reported in a response warning (`Warning` header and a `warnings` array), and `fieldValidation=Strict` rejects them with 400. This keeps existing clients working while typos stop being silent.
- **API extractor rejections are JSON errors.** A query string, path parameter, JSON body (400 syntax, 413, 415, 422) or WebSocket upgrade that axum rejects answers with the same status and an `ApiErrorResponse` body with a stable `error` code (`INVALID_QUERY`, `INVALID_PATH`, `MALFORMED_JSON`, `PAYLOAD_TOO_LARGE`, `UNSUPPORTED_MEDIA_TYPE`, `INVALID_BODY`, `INVALID_WEBSOCKET_UPGRADE`), never axum's text/plain body. Kubernetes answers every API error, including decode failures, with a `Status` object, and JSON:API requires error objects for every error response; one error schema lets clients parse every failure the same way.
- **NIST SP 800-52r2 requires TLS 1.3 support.** §3.1: servers shall support TLS 1.2 and agencies shall support TLS 1.3 by 1 January 2024, so a TLS 1.2-only server fails NIST-3.1.1.
- **Database `[retention] max_age_days` is enforced, and 0 disables it.** Retention runs whenever the database config is opened and hourly in the API server, like Prometheus TSDB retention and Grafana Loki's compactor, which delete expired data in the background without a separate command. `0` keeps data forever, as Loki's `retention_period: 0s` does, instead of deleting every scan.
- **API policies are tenant-scoped namespaces.** Like Kubernetes namespaced resources (names are unique per namespace, and the namespace is part of the request, with RBAC answering 403 for a namespace the caller may not use), each tenant has its own set of policy IDs under `<policy_dir>/tenants/<sha256(tenant)>/`; tenant-less principals use `<policy_dir>/`. Requests address the caller's tenant, administrators pick any with `?tenant=`, and principal ownership inside a namespace is unchanged. Legacy tenant-owned files move into their tenant's namespace at startup; unowned legacy files stay admin-only in the tenant-less namespace.
- **API request timeouts are 503 with Retry-After, not 408.** RFC 9110 §15.5.9 defines 408 as the server giving up waiting for the client to send its request; a handler that exceeds `request_timeout_seconds` is a temporary server-side condition, which §15.6.4 assigns to 503, with `Retry-After` (§10.2.3) telling the client when to retry. The error code stays `TIMEOUT`.
- **CSP `'unsafe-inline'` is penalised only when it allows inline script.** Mozilla Observatory scores `'unsafe-inline'` in style-src only as neutral (`csp-implemented-with-unsafe-inline-in-style-src-only`) and deducts for script; inline style alone is reported as `INFO`.
- **Certificate key sizes for non-RSA/EC key types.** RSASSA-PSS keys report their modulus size and DSA keys the size of p, as OpenSSL does; In compliance and `--policy`, DSA is held to the RSA minimums because NIST SP 800-57 Part 1 Table 2 gives finite-field and RSA keys the same size thresholds; the rating instead treats DSA as an unsupported key (see "Certificates with DSA, GOST or unrecognised keys are graded T" below). EdDSA and X25519/X448 keys report their encoded key length (RFC 8032, RFC 7748): Ed25519/X25519 256, Ed448 456, X448 448 bits (OpenSSL's EVP_PKEY_bits says 253 for the 25519 curves, which would trip the "256+ recommended" EC advisory for a 128-bit-secure key), and are judged as elliptic-curve keys.
- **`Access-Control-Allow-Origin: *` costs no header points.** Mozilla Observatory scores it neutral (`cross-origin-resource-sharing-implemented-with-public-access`), securityheaders.com does not grade it, and the Fetch CORS check rejects credentialed responses with a wildcard origin, so `*` with `Access-Control-Allow-Credentials: true` exposes nothing. Both are `INFO`.
- **`X-XSS-Protection` costs no header points.** Mozilla HTTP Observatory v2 no longer scores the header (its test table has no X-XSS-Protection test) and securityheaders.com does not grade it. An enabling value (`1; mode=block`) stays an `INFO` finding recommending `0` or removal, per OWASP Secure Headers; browsers read the first token, so `0; mode=block` disables the auditor.
- **Cookies and CORP/COOP/COEP feed the header score as Mozilla HTTP Observatory v2 scores them.** The cookie result follows Observatory's `cookies` test (mdn/mdn-http-observatory `src/analyzer/tests/cookies.js`): one result, the most serious in its `goodness` order, over the cookies of every response in the redirect chain (its cookie jar), with session = name containing `login`/`sess`, anti-CSRF = `csrf`, and HSTS protection = max-age >= 15768000 or preloaded. Observatory's modifiers map to the nearest severity deduction (-5 LOW, -10 MEDIUM, -20 HIGH, -30/-40 CRITICAL). An unrecognised CORP/COOP/COEP value is LOW (Observatory -5); absent costs nothing. Tokens are compared case-sensitively, as the Fetch CORP check and HTML COOP/COEP parsing do (Observatory lowercases CORP). Observatory's bonuses (+5 cookies with SameSite, +10 CORP/COOP/COEP) are not modelled: the CipherRun score has no extra credit above 100. `__Host-`/`__Secure-` cookies that break their prefix rules are rejected by browsers (RFC 6265bis §4.1.3), so they are an INFO finding and not scored.
- **The HTTP security-header score and grade are Mozilla HTTP Observatory v2's.** Source: the tests_and_scoring table (developer.mozilla.org/en-US/observatory/docs/tests_and_scoring) and mdn/mdn-http-observatory `src/grader/charts.js` (`SCORE_TABLE`, `GRADE_CHART`, `MINIMUM_SCORE_FOR_EXTRA_CREDIT` = 90) and `src/scanner/index.js`: one result per test with its exact modifier, baseline 100, bonuses only when the penalty-only score is >= 90, floor 0, A+ from 100 down to F below 25. CipherRun's own findings stay as an informational list. Intentional divergence: HSTS keeps the recorded first-HTTPS-response rule (RFC 6797 §8.1). All Observatory v2 tests run, including `redirection` (plain-HTTP route on port 80; preloaded hosts need `--hsts-preload`), `subresource-integrity` and `<meta>` CSP/Referrer-Policy (HTML read up to 2 MiB) and CORS (OPTIONS preflight with Observatory's `Origin`).
- **Post-quantum certificate keys are judged strong; unknown key types fail closed.** ML-DSA (NIST FIPS 204), SLH-DSA (FIPS 205) and composite ML-DSA (RFC 10073) are approved signature algorithms with fixed parameter sets, so they carry no key size and pass compliance key-size rules and `--policy` `min_key_size`. A key of no recognised type (GOST, an unassigned OID) still parses, but compliance key-size rules fail it closed (`Unrecognized Key Type`), since no NIST/PCI/Mozilla profile admits it.
- **AIA intermediate fetching is on by default, without `--phone-out`, only for untrusted chains.** This is what Chrome, Edge, Safari and SSL Labs do ("extra download"); Firefox instead ships intermediates. The download is SSRF-guarded and size- and time-bounded, and the chain keeps a ChainIncomplete issue (SSL Labs caps it at B).
- **Observatory CORS: credentialed origin reflection is graded universal-access (-50).** mdn-http-observatory `src/analyzer/tests/cors.js`, its unit test and `charts.js` define this, but the live service never reports it (it reads the sent `Origin` from axios's `response.request.headers`, which Node's request object lacks; httpbin.org gets restricted-access there). CipherRun follows the test as written, since credentialed reflection is the vulnerability the result describes.
- **Compliance and policy certificate rules judge the whole verified path.** Key-size and signature-algorithm rules apply to the leaf and every intermediate on the issuance path (CA/B Forum BRs 6.1.5 and 7.1.3.2 cover subordinate CAs; browsers and SSL Labs reject SHA-1 intermediates), but not to a self-signed root or a final copy of a stored root, whose signatures clients never verify.
- **`--mx --port N` evaluates DANE and MTA-STS for the scanned port only.** DANE looks up `_N._tcp.<mx>` (RFC 6698 §3 TLSA owner naming), so the scanned certificate is matched against the records published for that service, never against `_25._tcp` (RFC 7672 DANE for SMTP covers port 25 relay). The MTA-STS certificate requirement (RFC 8461 §4.2) applies to MX delivery on port 25, so on other ports the per-MX `certificate_valid` is null and the report warns `mx_certificates_not_checked: port N`; TXT, policy and MX coverage are port-independent and still evaluated.
- **API `/metrics` is administrator-only, and every 401 carries a challenge.** The Prometheus counters are process-wide (all tenants' traffic, scan totals and queue depth), so non-admin credentials get 403, as Kubernetes RBAC requires an explicit grant for the `/metrics` non-resource URL. A 401 always sends `WWW-Authenticate: Bearer realm="cipherrun"` (RFC 9110 §15.5.2, RFC 6750 §3), and credentials for another `Authorization` scheme are a 401, not a 400.
- **Certificates with DSA, GOST or unrecognised keys are graded T.** No major browser (Chrome/BoringSSL, Firefox/NSS, Safari, Edge) accepts DSA (BoringSSL removed DSA; NSS and Apple offer no DSA signature algorithms for TLS server certificates), GOST (RFC 7091/9215) or an unknown SubjectPublicKeyInfo algorithm in WebPKI, and CA/B Forum BR 6.1.5/7.1.3.1 admit only RSA and ECDSA P-256/384/521 keys, so such a certificate cannot authenticate the server to any client. SSL Labs grades certificates clients cannot use or trust as T ("Certificate not trusted"; SSL Labs Rating Guide, trust issues). A DSA/GOST/unknown key on the leaf or any intermediate raises a Critical `UnsupportedKeyAlgorithm` issue, and the rating sets grade T, score 0 and certificate score 0; the key-exchange score is unaffected because it is derived from the cipher suites, not inflated by an unsized key. ML-DSA/SLH-DSA/composite keys stay strong (FIPS 204/205 decision above). RSA-PSS and EdDSA keep the size thresholds of the key-size decision above (SSL Labs key-exchange table: under 1024 bits F, under 2048 capped at B); DSA keeps them only in compliance and `--policy`.
- **RSASSA-PSS is judged by its parameter hash; EdDSA per framework source.** The certificate parser names PSS signatures `rsassa-pss-<hash>` (absent hash = SHA-1, RFC 4055 §3.1), so SHA-256/384/512 PSS passes hash allow-lists and PSS-SHA-1 hits `sha1` denials (NIST SP 800-131A, CA/B Forum BR 7.1.3.2 PSS encodings). Ed25519/Ed448 (FIPS 186-5 approved) are allowed in PCI DSS v4 ("strong cryptography"), GDPR (Art. 32 "state of the art") and SOC 2, which set no algorithm list of their own; they stay outside the allow-list of NIST SP 800-52r2 (§3.1 lists only RSA, ECDSA and DSA server certificates), HIPAA (HHS guidance defers to SP 800-52) and Mozilla modern/intermediate (Mozilla Root Store Policy §5.1 and CA/B Forum BR 7.1.3.2 admit no EdDSA).
- **Mozilla compliance profiles track the current Server Side TLS guidelines (6.0).** Source: ssl-config.mozilla.org/guidelines/latest.json (version 6.0, published 2025-03-05). Intermediate's cipher requirement is the guideline's allow-list (`ciphersuites` + `ciphers.iana`), not a deny-list of weak suites: CBC, DHE and static RSA suites are outside the profile, as Mozilla's own configuration checkers report.
- **NIST SP 800-52r2 cipher suites are an allow-list.** §3.3.1: "The server shall be configured to only use cipher suites that are composed entirely of NIST-approved algorithms ... Cipher suites that do not appear in this section, Appendix C, or Appendix D shall not be used." NIST-3.3.1 lists exactly those suites (AES-GCM/CCM/CBC, including the Appendix D RSA key-transport transition suites), so ChaCha20-Poly1305, Camellia, ARIA and SEED fail even in TLS 1.3, and ChaCha20 no longer counts as a preferred AEAD there.
- **FIPS PQC readiness requires an ML-KEM key exchange group.** FIPS 203 standardises ML-KEM (512/768/1024) and NIST IR 8547 schedules quantum-vulnerable key establishment for deprecation, so `nist-fips-pqc` (FIPS-PQC-2.2) needs the server to accept X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 (draft-ietf-tls-ecdhe-mlkem) or pure MLKEM512/768/1024 (draft-ietf-tls-mlkem). The pre-standard X25519Kyber768Draft00 is not FIPS 203 and does not count; unenumerated groups fail closed.
- **`--policy` files reject unknown keys.** A policy is a gate, so a misspelled rule key would silently disable the rule it names. Policy files follow `kubectl`'s default `--validate=strict` (Kubernetes field validation, Strict = unknown or duplicate fields are errors), not the API's request-body Warn default: every policy struct rejects unknown fields, and keys beside the top-level `policy:` wrapper are rejected too.
- **Certificate validity limits follow the issuance date.** `ValidityTooLong` holds a publicly trusted leaf to the CA/Browser Forum maximum in force on its notBefore date (BR 6.3.2 and the BR 1.2.2 Relevant Dates, Ballot SC-081): 47 days from 2029-03-15, 100 from 2027-03-15, 200 from 2026-03-15, 398 from 2020-09-01, 825 from 2018-03-01, 39 months from 2015-04-01, 60 months from 2012-07-01, ten years before. Day counts are Chrome's (`net/cert/cert_verify_proc.cc` `HasTooLongValidity`, which already enforces the 200/100/47-day schedule; month limits in their most permissive reading: 39 months = 1188 days, 60 months = 1827, ten years = 3652), and zlint's validity lints likewise apply each limit only from its effective date. Current Chrome checks pre-2026 certificates only against 398 days because older ones have all expired; CipherRun keeps the older tiers so an expired pre-2020 certificate is reported as expired, not as one that broke a rule that did not yet exist.
- **The monitor checks every resolved address of a domain.** SSL Labs assesses each IP address of a host as its own endpoint (API v3 `endpoints`, one per address, tested in turn, and one can fail while the others succeed), and multi-IP certificate checkers such as wycore/check-ssl "resolve all IPs belonging to a certain domain, check every one of them". A single-address check compares whichever backend DNS lists first against the one it listed last time, so load balancers, CDNs mid-rotation or regional issuers produce flapping change alerts. Each check fetches the leaf of every address (at most 4 at once; an IPv4/IPv6 family this host cannot reach at all is dropped, as in a scan; `--allow-private`/`--allow-cidr` apply to every address) and keeps a baseline per address (the 64 most recently seen, so round-robin answers that return part of the pool do not re-alert). A change alert compares an address with its own baseline; an address not seen before alerts only when it serves a certificate the domain is not already known to serve (a host that moved to a new address with a new certificate). Expiry alerts follow the earliest-expiring certificate among the addresses, since a client can land on any of them. A failed address raises a scan failure naming it ("from N of M addresses") while the others are still checked.
- **Forward secrecy is graded by the source's own verb.** NIST SP 800-52r2 §3.3.1.1 says to "prefer ephemeral keys over static keys" in a list that "does not have to be strictly followed", and §3.3.1 and Appendix D list static (EC)DH and (transition) RSA key transport suites as acceptable, so NIST-3.2 is a Medium preference: suites without forward secrecy are a warning (`ForwardSecrecy` `preferred: true`), not a failure, and unenumerated suites are left to the NIST-3.3.1 allow-list, which fails closed. HIPAA (HHS defers to SP 800-52), GDPR (Art. 32 "state of the art") and SOC 2 set no forward-secrecy mandate either, so their Medium forward-secrecy requirements are warnings too.
- **A compliance requirement's severity is its source's obligation.** The engine derives pass/fail from violation severity (High/Critical fails, lower warns), so a "shall"/mandatory requirement is High or Critical with a rule that can fail it, and a "should"/recommended one is Medium or lower with rules that only warn (a built-in test enforces this). AEAD suites are recommendations: the SOC 2 Trust Services Criteria and GDPR Art. 32 name no cipher mode, and HIPAA 164.312(e)(2)(i) integrity controls is an addressable specification whose referenced NIST SP 800-52r2 suites include CBC-HMAC. SOC2-CC7.2 keeps failing an invalid or expired certificate, so it is High.
- **PCI DSS 4.2.1 checks revocation; an unconfirmed status warns.** PCI DSS v4.0.1 Requirement 4.2.1 requires certificates "confirmed as valid and are not expired or revoked", so `PCI-4.2.1-certificates` sets `require_revocation_check`. In every compliance pack a `Revoked` status is Critical (fails), while no revocation data, OCSP `unknown` (RFC 6960 §2.2: the responder does not know the certificate) or a lookup error is Medium (warns): it does not show the certificate is revoked, the same treatment as an inconclusive probe of a prohibited protocol. A `--policy` `require_revocation_check` rule follows the policy pattern for inconclusive checks instead: each case is raised with the rule's action under its own rule path (`certificates.require_revocation_check` revoked, `certificates.revocation_unverified`, `certificates.revocation_missing`).
- **HIPAA requirement IDs follow 45 CFR 164.312 paragraphs.** Source: eCFR 45 CFR 164.312. (e)(1) transmission security ("guard against unauthorized access to electronic protected health information that is being transmitted") holds the protocol and server certificate checks (validity, key strength, signatures: a forged or invalid certificate lets an impostor receive ePHI); (e)(2)(i) integrity controls holds AEAD; (e)(2)(ii) encryption holds the cipher suite checks (NIST allow-list, weak ciphers, forward secrecy). The old IDs cited (a)(1) access control, (a)(2)(iv) encryption and decryption, (b) audit controls and (c)(1) integrity, which govern access, at-rest encryption, activity logging and data alteration, not TLS. Checks sharing a paragraph carry a suffix, as the PCI 4.2.1 IDs do, and no old ID is reused for a different check (old `-e-2-i` was forward secrecy). The vulnerability check stays under 164.308(a)(8) evaluation.
- **HIPAA cipher suites follow NIST SP 800-52r2.** HHS "Guidance to Render Unsecured PHI Unusable" (74 FR 42740) names NIST SP 800-52 as the standard for encrypting data in motion, so HIPAA-164.312-e-2-ii-cipher-suites applies NIST-3.3.1's allow-list through `rules_from` (one source of truth, not a copy); ChaCha20-Poly1305 fails it as it fails NIST.
- **Mozilla certificate fields judge the server certificate.** In Server Side TLS guidelines 6.0 (ssl-config.mozilla.org/guidelines/6.0.json), `certificate_types`, `certificate_curves` and `certificate_signatures` describe the certificate the server presents, and Mozilla's own evaluator (tls-observatory `mozillaEvaluationWorker`) checks the type and signature on the single server certificate (`cert.Key.Alg`, `cert.SignatureAlgorithm`); the curves come from the guidelines JSON. So modern requires an ECDSA P-256/P-384 leaf key (MOZ-MODERN-8, High) and intermediate an ECDSA P-256/P-384 or RSA key (MOZ-INT-10); the signature list applies to the leaf only (`leaf_only: true`), so an RSA-signed intermediate (Let's Encrypt E-series under ISRG Root X1) meets modern. A leaf signature outside the list fails (High, through the rule's `not_allowed_severity: high`): a level's definition is the set of conditions it requires, and tls-observatory adds "use a certificate signed with ..." to the level's failures, so the server does not meet the profile. Other packs' signature allow-lists keep the Medium default. MD5/SHA-1 still fail on the whole path per the path decision above.
- **PCI DSS has no forward-secrecy mandate; its IDs follow v4.0.1.** PCI DSS v4.0.1 Requirement 4.2.1 asks for strong cryptography (trusted, valid, unexpired certificates; only secure protocol versions, algorithms and key sizes; no fallback), and the glossary defines strong cryptography as industry-tested algorithms with at least 112 bits of effective strength; nothing requires ephemeral key exchange. So PCI forward secrecy (and AEAD) is a Medium warning. Every TLS check belongs to 4.2.1 (4.2.2 is end-user messaging), so the IDs are `PCI-4.2.1-<check>`, and known vulnerabilities map to 6.3.3 ("system components are protected from known vulnerabilities"); 2.2.7 and 8.3.2 reuse the same strong-cryptography checks.
- **A scan target the API cannot reach is a gateway error, not 500.** The target of a synchronous scan (compliance check, policy evaluation) is the upstream server the API acts on behalf of, so RFC 9110 §15.6.3 (502 Bad Gateway: invalid response or failure from an inbound server) and §15.6.5 (504 Gateway Timeout: no timely response from an upstream server) apply: a name that does not resolve is 502 `TARGET_DNS_FAILED`, a refused or failed TCP connect 502 `TARGET_UNREACHABLE`, a connected target that breaks the TLS/STARTTLS handshake 502 `TARGET_HANDSHAKE_FAILED` (including one whose reply to the ClientHello is not TLS, such as an HTTP or SSH service on the port, and a failed RDP negotiation), and a target that never answers 504 `TARGET_TIMEOUT` (including a connection that never answers the ClientHello). A target the scanner refuses (SSRF/private scope) stays 400, and any other scan failure stays 500 `INTERNAL_ERROR`, so 5xx `INTERNAL_ERROR` always means a CipherRun fault. Messages name only the target, its resolved addresses and the failure kind (no resolver, TLS-library or server text). Queued scan jobs carry no error code; their `error` text already names the failure.
- **0-RTT replay on a server without TLS 1.3 is not vulnerable.** Early data exists only in TLS 1.3 (RFC 8446 §2.3, §4.2.10), so a server whose TLS 1.3 protocol probe is conclusively negative cannot be replayed; testssl.sh `run_early_data` likewise reports "(no TLS 1.3)" instead of a finding. Like the fallback SCSV decision below, a check that does not apply is Not vulnerable, not inconclusive; it stays inconclusive only when TLS 1.3 support itself is unknown.
- **TLS_FALLBACK_SCSV on a TLS 1.3-only server is not vulnerable.** testssl.sh reports "No fallback possible (OK), TLS 1.3 is the only protocol" (`run_tls_fallback_scsv`), and TLS 1.3 carries its own downgrade sentinel (RFC 8446 §4.1.3), so there is nothing to protect. A server offering one older protocol only stays Inconclusive, following SSL Labs' "Unknown (requires support for at least two protocols, excl. SSL2)".
- **API `worker_allowed_cidrs` admits private IP literals inside it.** The allow-list is a destination scope, so it is checked against the address the scan connects to whatever form the target takes (OWASP SSRF Prevention Cheat Sheet: validate the destination IP against the allow-list, after resolution for names), exactly as the CLI's `--allow-cidr` does: an IP literal or `options.ip` override inside a listed CIDR is accepted on `POST /scan`, compliance and policy evaluation, one outside is a 400, and `localhost`/`.local`/`.internal` names are judged on their resolved addresses when a scope is configured.
- **SDK clients resend only requests that are safe to repeat.** RFC 9110 §9.2.2 lets a client retry automatically only idempotent requests; urllib3's default `allowed_methods` is exactly that set. The Python SDKs retry connection failures (the request never reached the server) for every method, and 5xx answers and timeouts only for GET/HEAD/PUT/DELETE/OPTIONS/TRACE and for a POST carrying an `Idempotency-Key` the API honours (`POST /api/v1/scan`, the IETF httpapi Idempotency-Key draft); `evaluate_policy` and other POSTs are not resent.
- **Distributed scans: the API node admits, the worker enforces, and both scopes apply.** Like Kubernetes, where admission control runs at the API server when a request enters and the kubelet still enforces its own node-level checks before it runs the pod (an admitted pod can be rejected by the node, e.g. unsafe sysctls), and as the OWASP SSRF Prevention Cheat Sheet's defense in depth asks (validate the destination at the application and again where the connection is made, after resolution, against DNS rebinding): `POST /api/v1/scan` checks the target against the API node's `worker_allowed_cidrs`, resolving hostnames (with the `-4`/`-6` filter) so a name and an IP literal pointing at the same address get the same 400; the worker re-validates every target and resolved address against its own `worker_allowed_cidrs` at connect time. The effective scope is the intersection. A name the API node cannot resolve, or that has no address of the requested family, is queued and left to the worker (split-horizon DNS), logged at DEBUG `scan.request.admission_deferred`.
- **Queued scans retry transient target failures only.** Google AIP-194 retries UNAVAILABLE but never INVALID_ARGUMENT or NOT_FOUND, Kubernetes Job `podFailurePolicy` fails the job at once on a non-retriable exit code, and Sidekiq/SQS dead-letter what cannot succeed. A scan failing with invalid input (bad target or options, target outside `worker_allowed_cidrs`) or an authoritative DNS "no such name" (NXDOMAIN or NODATA, RFC 2308 negative answers) is dead-lettered on its first attempt and logged as WARN `scan_job.failed_permanently`; timeouts, refused/reset connections, handshake failures and resolver failures (SERVFAIL, no answer) are retried up to `MAX_SCAN_ATTEMPTS` (3).
- **Executor shutdown has a grace period; each scan attempt has a deadline.** On SIGTERM/SIGINT the API server's executor and `--worker` wait `shutdown_grace_seconds` (default 25: an application grace must end before the platform's, and Kubernetes `terminationGracePeriodSeconds` defaults to 30 s, after which it sends SIGKILL, so 25 s leaves time to requeue the released jobs; systemd `TimeoutStopSec` plays the same role: SIGTERM, graceful drain, then SIGKILL) for running scans, then cancel them and return their jobs to the queue without spending an attempt, so a hung scan neither blocks shutdown until the supervisor kills the process nor leaves its job running until the one-hour lease expires. The grace starts with the signal, not after the HTTP drain, and bounds the HTTP drain too: open connections still unfinished when it ends are closed (Go's `http.Server.Shutdown` drains until its context deadline, then returns), so a stalled client cannot keep the process alive. `0` releases at once, as a zero Kubernetes grace period kills at once. Each attempt is capped by `max_scan_duration_seconds` (default 3600, the database lease length; must be positive, like Kubernetes Job `activeDeadlineSeconds`): an over-long attempt is cancelled and fails with a `timeout` error, which the retry policy treats as transient (Google AIP-194 retries DEADLINE_EXCEEDED/UNAVAILABLE).
- **Missing HSTS keeps an A; it only blocks A+.** The SSL Server Rating Guide 2009r note says "HSTS disabled or invalid receives a warning, grade set to A-", but SSL Labs' live assessments still grade servers without HSTS as A and require HSTS only for A+, so CipherRun follows the live behaviour, the reference these grades are compared against (A- comes from the no-TLS-1.3 cap and the warning paths).
- **`--serve` refuses to start without configured API credentials.** It never generates a key at startup: a key only written to a log is unusable and a secret in the logs, and printing it would leak it into captured container/systemd output. Like `vault server`, which refuses to start without `-config`, and per CWE-1188 (insecure default initialization) and OWASP ASVS v4 §2.10/§14.1 (no default or generated credentials outside configuration), `--serve` without `--api-config` exits 1 with a stderr message pointing to `--api-config-example <FILE>`, which writes an Admin bootstrap credential (hash in the TOML, plaintext in an owner-only token file), the flow the README Docker quick start documents. Jupyter and Elasticsearch print a generated secret once instead; that fits interactive single-user tools, not a server usually started by an init system.
- **A `--port` that contradicts the target's own port is an error.** `host:443 --port 8443` (single target, each `-f` line, and every mode that takes the positional target) is rejected with an error naming both ports; equal ports, a bare host, and a URL whose port is only its scheme default (`https://host`) are accepted. No reference tool silently picks one of two port sources: sslscan, sslyze and testssl.sh take the port only from the target (`host:port`), and nmap 7.99 refuses a `host:port` target outright ("Failed to resolve") because the port belongs to `-p`; RFC 3986 §3.2.3 makes the port part of the authority the user wrote, so overriding it silently scans a service the user did not name. `--mx` takes a domain (a `:port` there is already an invalid hostname) and the API scan request has no separate port field, so neither has two sources.
- **A revoked certificate grades F, not T, and stays F with trust ignored.** SSL Labs' live API (v3, 23 Dec 2026) grades revoked-rsa-dv.ssl.com and digicert-tls-rsa4096-root-g5-revoked.chain-demos.digicert.com `F` with `gradeTrustIgnored` `F` (certificate `issues` = 16, revoked; `revocationStatus` 1), although both serve TLS 1.2/1.3 with forward secrecy, AEAD and no vulnerabilities, so revocation is a certificate failure of its own and not one of the trust issues the T grade and `gradeTrustIgnored` cover. CipherRun grades a confirmed revoked leaf F (score 0) also under `--no-check-certificate`; without that flag a certificate that is also untrusted keeps T, the worse grade.
- **API, database and monitor config files reject unknown keys.** Prometheus and Alertmanager load their configuration with strict YAML decoding (`yaml.UnmarshalStrict`: "field X not found in type config.plain" stops the process), and the `--policy` decision above follows `kubectl --validate=strict`. A misspelled key in a server or monitor config (`worker_allowed_cidr`, `[retentoin]`, `[monitor.alerts.slak]`) otherwise leaves a security scope, retention or alert channel at its default without a word, so `--api-config`, `--db-config`, `--monitor-config` and `--ct-monitor-config` TOML files reject unknown keys and sections, naming the file and the key. The API's request-body Warn default is unchanged: it serves remote clients that must keep working across versions.
- **Compliance rule packs come only from the binary.** Every other data file is embedded (`include_str!`), testssl.sh reads its data from its install directory and never the working directory, and CWE-427 (uncontrolled search path element) covers reading trusted data from the current directory. A `data/compliance/<pack>.yaml` in the working directory (an old checkout, a directory another user controls) used to replace the bundled pack and change verdicts silently; it is no longer read.
- **Policy `extends` is a deep merge; lists replace.** Helm merges values files this way (maps are merged key by key, a list in the overriding file replaces the default list, and `null` deletes an inherited key; helm.sh/docs/chart_template_guide/values_files), as do JSON Merge Patch (RFC 7386: objects merge recursively, `null` removes, arrays replace) and Kubernetes strategic merge patch for lists without a patch-merge key. A child that overrides one field of a section keeps the parent's other fields and `action`, so the parent's gate cannot be dropped by accident. `exceptions` is the one list that accumulates (parent's waivers, then the child's), like strategic merge patch's `merge` strategy, preserving the previous behaviour.
- **API policy `extends` is a namespaced reference resolved when used.** A policy stored through the API names its parent by policy ID, and the reference resolves only in the policy's own tenant namespace and only to a policy the caller may read (403/404 rules unchanged), like Kubernetes object references, which carry no namespace of their own and name an object of the referrer's namespace (a Pod's `configMapRef`/`secretRef`, kubernetes.io/docs/concepts/overview/working-with-objects/namespaces). Paths, `..` and foreign IDs are a 400. Kubernetes does not block deleting a referenced ConfigMap or Secret; the reference is resolved when used and the consumer reports the missing object. CipherRun does the same: create and update validate the merged policy (same deep merge, cycle and depth checks as `--policy`), every evaluation resolves the parent again, so parent updates apply to their children, and a parent that is gone or a stored policy that no longer loads makes evaluate answer 409 Conflict (RFC 9110 §15.5.10, a conflict with the current state of the resource) naming the reason.
- **Monitor email TLS follows Prometheus Alertmanager.** `smtp_port = 465` is implicit TLS (RFC 8314 §3.3, Alertmanager's port-465 rule); other ports require STARTTLS while `use_tls` is true, which is the default like Alertmanager's `smtp_require_tls: true`. `use_tls = false` is plaintext and is accepted only to a loopback `smtp_server`, as Go's `smtp.PlainAuth` (used by Alertmanager) refuses to send credentials over an unencrypted non-localhost connection.
- **Anonymous cipher suites grade F.** The SSL Labs SSL Server Rating Guide's key exchange table scores "Anonymous key exchange (no authentication)" 0, and a zero in any category grades F. A server accepting any `TLS_DH_anon_*`/`TLS_ECDH_anon_*` (authentication "None") suite gets key exchange score 0 and grade F, also under `--no-check-certificate` (an untrusted certificate keeps T, like SSL Labs' grade with `gradeTrustIgnored` F).
- **SARIF, JUnit and `--fail-on` cover certificate, protocol and cipher findings.** A CI gate on a report must not pass a server every TLS checker fails. SARIF 2.1.0 (§3.27.10 `level`: `error` = serious problem, `warning`, `note`; §3.49 reportingDescriptor rules) carries one result per finding with a stable rule ID, and JUnit a failed test case. Severities follow testssl.sh 3.2 (`run_protocols`: SSLv2 offered CRITICAL, SSLv3 HIGH, TLS 1.0/1.1 LOW; `run_cipherlists`: NULL, aNULL and EXPORT CRITICAL, LOW (DES, RC2, RC4) HIGH, 3DES/IDEA MEDIUM); certificate issues keep the validator's severity shown in the terminal and JSON, and a revoked certificate is CRITICAL. testssl.sh's LOW "obsoleted CBC" list is not reported (nearly every TLS 1.2 server offers CBC). `--fail-on` gates on the same findings, so its exit code and the reports agree. Every SARIF rule is tagged `security` and carries `properties.security-severity` (GitHub "SARIF support for code scanning": a score string in (0.0, 10.0], over 9.0 critical, 7.0-8.9 high, 4.0-6.9 medium, 0.1-3.9 low) with Trivy's SARIF scores for its severities: critical 9.5, high 8.0, medium 5.5, low 2.0; info rules get no score, so a note is not ranked as a security alert.
- **A port that answers in a non-TLS protocol is not a TLS target.** testssl.sh stops with "doesn't seem to be a TLS/SSL enabled server" (exit non-zero) and sslyze's connectivity check rejects the server before scanning, instead of listing every protocol as unsupported. CipherRun's reachability gate treats a reply to its ClientHello whose first byte cannot start a TLS record (content types 20-24, RFC 8446 §5.1, RFC 6520) or an SSLv2 two-byte-header record (high bit set) as "not a TLS/SSL service": the scan is refused (exit 1, API 502 `TARGET_UNREACHABLE`, like the silent-service case), quoting the first bytes received. A close or reset still counts as an answer.
- **Exit-code precedence: an operational failure outranks findings.** When a run meets several exit conditions it exits with the first of `1` (a target, address or phase failed), `3` (policy/compliance), `2` (`--fail-on` finding), `4` (drift), in single-target, mass (`--file`/`--asn`/`--cidr`) and `--scan-all-ips` runs alike. POSIX `grep` sets the same order (exit status >1 when an error occurred, even if lines were selected, unless `-q`), and pytest reports an interrupted or erroring run (2-4) rather than "tests failed" (1): a non-zero code from an incomplete run says first that the run is incomplete, since the missing targets may hold more findings; every finding still reaches the report, SARIF and JUnit. Any non-zero code fails a CI gate either way.
- **`incorrect_sni_alerts` means SSL Labs' "Incorrect SNI alerts".** Ivan Ristić defined the check when he added it to SSL Labs 1.16.0 (ssllabs/ssllabs-scan issue #78): it targets "SNI-aware servers [that] don't have the correct site name configured", and fires "only if the server serves a working certificate but also sends a SNI alert (warning)", which breaks Java and IE. The SSL Labs API v3 has no field for it. CipherRun sends the ordinary hello naming the scanned host and flags a warning-level `unrecognized_name` alert in a flight that also carries a ServerHello. A fatal alert for a name the server does not serve (Cloudflare's `handshake_failure`) is not flagged, since RFC 6066 §3 lets a server abort the handshake there. SSL Labs shows "No" for www.ietf.org and cloudflare.com.
- **Bad logging environment values warn and keep running.** An unknown `CIPHERRUN_LOG_FORMAT` (anything but `json`/`text`, any case) falls back to text logs with a `logging.format.unknown` WARN written straight to stderr, the same treatment as an invalid `RUST_LOG` directive, which follows tracing-subscriber's `EnvFilter` (valid directives apply, invalid ones are reported and skipped). Environment variables are ambient settings inherited by the CLI, `--serve` and `--worker` alike, and the project's logging rule says a logging failure must not stop the application, so a typo is surfaced, not fatal (unlike a `--policy` or config file, which is a gate and fails closed).
- **A multi-IP protocol inconsistency is as severe as the weak backend's grade cap.** A client can land on any address, so the address with the worse setting sets the risk, and the severity follows the SSL Labs cap that setting carries (SSL Server Rating Guide; CipherRun `protocol_caps`): SSL 2.0 offered on some backends is Critical (F), SSL 3.0 High (capped at C, 2009g), TLS 1.0/1.1 Medium (capped at B, 2009q), and TLS 1.3 missing Low (capped only at A-, 2009r). TLS 1.2 missing is Low: a TLS 1.3-only backend is not capped, and one without TLS 1.2 or 1.3 shows up in the grade inconsistency. The other kinds follow the same rule: a cipher-suite difference takes the finding severity of the weakest suite only some backends offer (testssl.sh classes as in SARIF: NULL/anonymous/export Critical, LOW High, 3DES/IDEA Medium, strong suites Low), and a grade difference the worst backend grade (F/T/M Critical, C-E High, B Medium, A+/A/A- Low; Unverified Medium, trust unknown).

## CipherRun skill upkeep

`.claude/skills/cipherrun/SKILL.md` is the usage guide for agents (how to build, scan, read results and avoid misleading conclusions). Whenever a change adds, removes or renames a flag or subcommand, changes defaults, output formats, exit codes, grading rules or a verdict's meaning, or uncovers a new gotcha, update the skill in the same change. Keep it short and accurate: it summarises, `--help` and the README stay authoritative.

## README upkeep

Keep each project's README aligned with every functional advancement. Update it in the same change as the code, tests, and support evidence; describe user-visible behavior and support limits accurately, and do not promote bounded evidence into a broader support claim.

## Main-only publishing

For r2morph, integrate work into `main` and push only `main` (`git push origin main`). Never force-push. Before deleting a branch, verify its commits are reachable from `main`; remove integrated work branches after publishing.

## Git and Rust build hygiene

- Commit messages MUST follow the [Conventional Commits 1.0.0 specification](https://www.conventionalcommits.org/en/v1.0.0/#specification).
- When the Rust build output directory `target/` exceeds 100 GB, automatically run `cargo clean` to reclaim build artifacts.

## Stack lifecycle and EOL checks

- Before changing or validating the stack, identify its languages, runtimes, base operating-system images, databases, and other runtime products from manifests, CI, containers, and deployment files.
- For each product tracked by endoflife.date, run `eol-cli products get <product>` (or comma-separated product names) and inspect every release used by development, CI, packaging, and deployment. Do not infer support status from a version number or an old CI job.
- Always use the newest available release that is currently active/non-EOL as the primary development and CI version. Prefer the newest active release (the one with the latest version), not an older release merely because its EOL date is farther away. Confirm the exact version with the relevant runtime's version command.
- Upgrade the declared minimum/runtime constraints and pinned container images when they have reached EOL. Keep compatibility jobs only for versions the project intentionally supports; remove EOL compatibility targets or raise the minimum version instead of treating an EOL release as a supported baseline.
- Before upgrading a stack component, check dependency and platform compatibility, update manifests, lockfiles, CI, containers, and user-facing support documentation together, then run the relevant tests/builds. Do not blindly change unrelated third-party dependencies.
- Re-run these checks when adding or changing stack components and during release preparation. Record any unavailable eol-cli product or intentional pinned exception with its owner, reason, and review condition.

### Rust lifecycle

- Run `eol-cli products get rust` before Rust development or validation. Use its newest active/non-EOL release for local work, CI, and builder images; confirm with `rustc --version`.
- Do not retain an EOL Rust MSRV/CI target as a compatibility promise. Raise `rust-version` and update CI/docs when that target becomes EOL, unless the project explicitly changes its support policy.

### Python lifecycle

- Run `eol-cli products get python` before Python development or validation. Use its newest active/non-EOL release for local work and CI, and test the declared minimum supported Python separately while it remains active.
- Keep `requires-python`, package metadata, tox, CI, and README support claims aligned. Raise the minimum and remove EOL Python jobs when the minimum release reaches EOL.

## Logging & Observability — Mandatory Development Rules

**These rules are mandatory for all new code, bug fixes, refactoring, and architectural changes.**

Logging and observability are core architectural requirements, not optional enhancements. Every change MUST preserve or improve the project's existing observability standards.

### 1. Mandatory Instrumentation

- Every new feature MUST include appropriate logging for significant operations, state transitions, failures, and outcomes.
- Every modified feature MUST preserve or improve its existing logging.
- Every new integration, background task, scheduled job, or external operation MUST provide sufficient diagnostic information.
- Application startup, shutdown, initialization failures, and critical lifecycle events MUST be observable.
- Significant operations SHOULD include execution duration and outcome when useful.
- Logging MUST be proportional to operational relevance. Do not log every function call unnecessarily.

### 2. Logging Architecture

- ALWAYS use the project's established logging abstraction, configuration, and conventions.
- NEVER introduce independent logging implementations without architectural justification.
- NEVER use `print`, `console.log`, `console.error`, or equivalent statements for production diagnostics when an established logger exists.
- CLI applications MUST keep functional stdout output separate from diagnostic logging.
- Prefer structured logging and stable, machine-readable event names.
- Logging MUST remain decoupled from business logic.
- Logging MUST NOT introduce unnecessary dependencies or infrastructure.

### 3. Logging Levels

Use logging levels consistently:

- TRACE: highly detailed execution diagnostics.
- DEBUG: technical information useful during debugging.
- INFO: significant successful operations and lifecycle events.
- WARN: unexpected but recoverable conditions.
- ERROR: failed operations requiring investigation.
- FATAL/CRITICAL: failures preventing continued operation, where supported.

NEVER use ERROR for expected business outcomes.

NEVER use INFO or ERROR for excessive routine diagnostic output.

### 4. Structured Context & Correlation

Relevant log events SHOULD include, where applicable:

- Timestamp (UTC).
- Severity level.
- Component or module.
- Stable event name.
- Operation name.
- Outcome.
- Duration.
- Correlation/request ID.
- Trace/span ID when tracing is enabled.
- Error type and code.

- Preserve correlation context across asynchronous boundaries when applicable.
- NEVER generate fake trace or span identifiers.
- Prefer consistent structured fields over string concatenation.
- Avoid high-cardinality or unnecessary contextual data.

### 5. Security & Privacy

- NEVER log passwords, credentials, tokens, API keys, session cookies, private keys, or other secrets.
- NEVER log unnecessary personal, confidential, or sensitive information.
- NEVER log complete request/response bodies by default.
- Apply redaction and data minimization before logging.
- Treat untrusted log data as potentially malicious.
- Prevent log injection and unsafe serialization.
- Stack traces MUST NOT expose sensitive data.
- Security-relevant actions MUST be auditable when required by the project's threat model.
- Security audit trails MUST NOT be treated as interchangeable with diagnostic logs.

### 6. Error Handling

- NEVER silently swallow unexpected exceptions.
- Log errors at the appropriate architectural boundary.
- Include actionable diagnostic context without exposing secrets.
- Preserve original error causes.
- Avoid logging the same exception repeatedly across layers.
- Expected errors MUST be handled without unnecessary error-level logging.
- Unhandled failures MUST be observable at the appropriate application boundary.

### 7. Performance & Reliability

- Logging MUST NOT significantly degrade application performance.
- Avoid expensive serialization when the configured log level is disabled.
- Avoid excessive logging inside hot paths, loops, and high-frequency events.
- Use sampling, rate limiting, or aggregation where appropriate.
- Logging failures MUST NOT crash the application unless explicitly required by audit or compliance guarantees.
- Respect the project's existing rotation, retention, buffering, and output policies.
- Offline-first applications MUST NOT depend on external logging services.

### 8. Testing Requirements

Whenever a change introduces or modifies observable behavior:

- Add or update tests for relevant log events.
- Verify correct severity and structured fields.
- Verify sensitive information is not exposed.
- Verify correlation propagation when applicable.
- Verify error paths remain observable.
- Ensure logging changes do not alter business behavior.

Tests SHOULD validate structured event properties rather than brittle human-readable message strings.

### 9. Definition of Done

**A development task MUST NOT be considered complete until:**

1. Relevant new operations are appropriately instrumented.
2. Existing observability has not regressed.
3. Errors and important outcomes can be diagnosed.
4. Logs follow established naming, severity, and structural conventions.
5. No sensitive information is exposed.
6. Relevant logging tests pass.
7. No unnecessary logging noise or performance regressions are introduced.
8. Logging documentation is updated when conventions or architecture change.

Before completing any development task, explicitly review its logging and observability impact.

If no additional logging is necessary, preserve the existing architecture and do not add artificial events.

**Golden Rule: Every significant operation must be diagnosable without modifying the source code or reproducing the issue with additional print statements.**
