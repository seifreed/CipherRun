# Delegated Credentials

CipherRun checks RFC 9345 delegated credentials as part of the certificate
phase (any scan that analyzes certificates; no flag needed). It costs one
extra handshake per scanned address, sent with the scan's SNI and STARTTLS
settings.

## How the probe works

The probe sends a ClientHello with the `delegated_credential` extension
(type 34) listing the signature schemes it accepts for the credential key:
`ecdsa_secp256r1_sha256`, `ecdsa_secp384r1_sha384`, `ecdsa_secp521r1_sha512`,
`rsa_pss_rsae_sha256/384/512` and `ed25519`. It reads the decrypted TLS 1.3
`Certificate` message through OpenSSL's message callback and looks for
extension 34 on the end-entity `CertificateEntry`.

A credential the server returns is checked the way RFC 9345 section 4.1.3 tells a
client to check it:

- the leaf certificate carries the DelegationUsage extension
  (`1.3.6.1.4.1.44363.44`);
- the leaf's keyUsage allows `digitalSignature` (a leaf with no keyUsage
  passes, as in NSS);
- the credential has not expired (`notBefore` of the leaf plus `valid_time`)
  and stays valid for no more than 7 days from now;
- the credential key's scheme (`dc_cert_verify_algorithm`) is one the probe
  offered;
- the leaf key's signature over the credential verifies (RSA PKCS#1, RSA-PSS
  and ECDSA with SHA-256/384/512).

## Verdicts

`delegated_credential.status` in JSON (also shown in the terminal, XML, CSV and
HTML):

| Status | Meaning |
|---|---|
| `not_offered` | The server sent its TLS 1.3 certificate without a credential, or it negotiated TLS 1.2 or older (credentials need TLS 1.3). |
| `verified` | A credential that passed every check above. |
| `invalid` | A credential a conforming client rejects; `issues` lists why. |
| `unverified` | A well-formed credential signed with a scheme the verifier does not support (e.g. `ed25519`). |
| `inconclusive` | The handshake failed before the Certificate message; `error_code` says why. |

On multi-IP scans the most noteworthy backend wins
(`invalid` > `verified`/`unverified` > `inconclusive` > `not_offered`).

## Limits

- A server that uses a credential signs CertificateVerify with the delegated
  key, which OpenSSL checks against the leaf key and rejects. The probe reads
  the credential before that point, so the verdict still holds, but it does
  not check the CertificateVerify signature made with the delegated key.
- The delegated public key itself is not parsed or checked against
  `dc_cert_verify_algorithm`.
- No public server serving delegated credentials was found to test against
  (December 2026: cloudflare.com, www.facebook.com and example.com return
  `not_offered`, and none of their leaf certificates carries DelegationUsage).
  The positive path is tested against a local OpenSSL server that attaches a
  signed credential to its leaf `CertificateEntry`.
