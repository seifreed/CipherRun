# Client Compatibility Profiles

The bundled client database is exposed as a versioned compatibility contract
through `ClientDatabase::compatibility_profiles()`.

Each profile records:

- `schema_version`: currently `1.0`.
- `id`, `family`, `version`, `display_name`, and `lifecycle`. `version` is the
  major version from the display name (`Android 9.0` is 9, `OpenSSL 3.5.0` is
  3, `Thunderbird (91.9)` is 91), not the digits of the short ID
  (`android_90`); it is `null` when the name carries none (`Baidu Jan 2015`).
- `simulation_backend`: `rustls`, or `captured_client_hello` for profiles
  simulated only by replaying their captured ClientHello.
- `simulation_support`: `rustls` for TLS 1.2/1.3 profiles,
  `captured_client_hello` for TLS 1.0/1.1/SSLv3 profiles whose capture is a
  TLS record (IE 8, Java 7u25, Android 4.x, ...) and for profiles sharing no
  cipher suite or group with rustls (Safari 5-8, Chrome 30, Opera 17), or
  `metadata_only` when the
  transport/protocol cannot be exercised (QUIC, SSLv2-format captures such as
  IE 6 and Java 6u45).
- `limitations`: explicit reasons a profile is not byte-for-byte emulated.

The source file remains useful for historical ClientHello metadata, but its
captured bytes are not presented as a browser emulation guarantee; they are
sent when the server refuses the rustls ClientHello (see below) and for
profiles whose highest protocol is TLS 1.0/1.1/SSLv3, which rustls cannot
offer. Such a profile without a replayable capture is reported as
inconclusive. Profiles requiring QUIC are classified as metadata-only. Updating
`data/client-simulation.txt` requires running the client-data tests and checking
the generated profile classifications before release.

At runtime the rustls simulator can only offer the AEAD ECDHE/TLS 1.3 suites
and the groups rustls implements, and it offers exactly the versions, suites
(in the client's order within each version) and groups of the captured
ClientHello that rustls implements; a test checks this for every profile. It
never substitutes rustls' defaults: a profile sharing no cipher suite or no
group with rustls (Safari 5-8, Chrome 30 and Opera 17 offer only CBC suites)
skips rustls and is simulated by replaying its captured ClientHello, like the
TLS 1.0/1.1 profiles. `highest_protocol` is the highest final version the
capture offers: Chrome 57/65 and Firefox 53/59/62 offered only TLS 1.3 drafts,
which RFC 8446 servers ignore, so they are TLS 1.2 clients (SSL Labs reports
Firefox 62 at TLS 1.2). When a server refuses that subset
(`handshake_failure`/`insufficient_security` alert, or it closes the
connection) and the profile also lists suites or groups the simulator cannot
send (CBC, static RSA, DHE, FFDHE, ...), the profile's captured ClientHello
(`handshakebytes`) is replayed on a new connection, as testssl.sh and SSL Labs
do. Only its server_name extension is rewritten (the target name, or removed
for an IP target or a client that sends no SNI), and a padding extension is
resized so the hello keeps its length. The server's answer is the result:

- an alert or a close before the ServerHello is a definitive failure
  (`inconclusive: false`) naming the alert, e.g. "Server refused the client's
  ClientHello with a HandshakeFailure alert: no cipher suite, group or
  signature algorithm in common" for a browser without DHE suites against a
  DHE-only server;
- a ServerHello gives the protocol, cipher suite (IANA name), ALPN and key
  exchange (`DH 1024` for DHE with the prime size from the ServerKeyExchange,
  `ECDH secp256r1`, `RSA`); for TLS 1.2 and older the Certificate message gives
  `certificate_type`. A protocol below the profile's `lowest_protocol` fails
  the client. TLS 1.3 encrypts the certificate, so certificate limits cannot be
  applied to a TLS 1.3 replay;
- a transport error during the replay, or a profile without a usable capture,
  keeps `inconclusive: true` with the reason.

The replay stops after ServerHelloDone (or the TLS 1.3 ServerHello) and does
not complete the handshake, like SSL Labs' handshake simulation. A rustls
handshake the server fails after its ServerHello (a rustls server picks the
signature scheme only then) is therefore not replayed: it is reported as a
failure with the server's alert.

The simulator offers each profile's signature_algorithms list exactly as its
captured ClientHello (extension 13) lists it, so a server whose certificate
key the client cannot verify refuses the simulated client as it refuses the
real one: current Chrome, Edge and Android offer no Ed25519, ECDSA P-521 or
SHA-1 schemes and fail against an Ed25519-only server. A profile without a
captured list offers the schemes rustls verifies.

The simulator offers each profile's ALPN list exactly as its captured
ClientHello (`handshakebytes`, extension 16) lists it: `h2`, `http/1.1` for
current Chrome, Firefox, Edge and Safari, `http/1.1` only for Android 11-14,
`spdy/3`, `http/1.1` for IE 11 on Windows 8.1, and none for Java, OpenSSL,
LibreSSL and mail clients. The negotiated protocol is reported in `alpn`; a
server that enforces ALPN and shares no protocol with the profile refuses the
handshake (`no_application_protocol`), which is reported as a failure.

After the handshake completes, the profile's certificate limits are applied as
SSL Labs' handshake simulation applies them: `minRsaBits`/`maxRsaBits` to an
RSA leaf key, `minEcdsaBits` to an ECDSA leaf key, and `requiresSha2` to every
certificate on the path the client verifies (the leaf and intermediates, not a
self-signed root or a stored root's cross-signed copy). A violation reports the
client as failed (`success: false`, `inconclusive: false`) with an `error`
naming the key size or signature, and keeps `certificate_type` and
`key_exchange`. `minDhBits`/`maxDhBits` apply to finite-field DH agreed by a
replayed ClientHello (a DHE ServerKeyExchange prime or an FFDHE TLS 1.3 group):
"Client rejects the server's 1024-bit DH group: below its 2048-bit minimum"
for OpenSSL 3.5, "... 2048-bit DH group: above its 1024-bit maximum" for
Java 7u25.
