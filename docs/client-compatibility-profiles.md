# Client Compatibility Profiles

The bundled client database is exposed as a versioned compatibility contract
through `ClientDatabase::compatibility_profiles()`.

Each profile records:

- `schema_version`: currently `1.0`.
- `id`, `family`, `version`, `display_name`, and `lifecycle`. `version` is the
  major version from the display name (`Android 9.0` is 9, `OpenSSL 3.5.0` is
  3, `Thunderbird (91.9)` is 91), not the digits of the short ID
  (`android_90`); it is `null` when the name carries none (`Baidu Jan 2015`).
- `simulation_backend`: currently `rustls`.
- `simulation_support`: `rustls` for TLS 1.2/1.3 profiles or `metadata_only`
  when the transport/protocol cannot be exercised by the runtime simulator.
- `limitations`: explicit reasons a profile is not byte-for-byte emulated.

The source file remains useful for historical ClientHello metadata, but its
captured bytes are not presented as a browser emulation guarantee. Profiles
whose highest protocol is TLS 1.0/1.1/SSLv3 and profiles requiring QUIC are
therefore classified as metadata-only. Updating
`data/client-simulation.txt` requires running the client-data tests and checking
the generated profile classifications before release.

At runtime the rustls simulator can only offer the AEAD ECDHE/TLS 1.3 suites
and the groups rustls implements. When a server refuses that subset
(`handshake_failure`/`insufficient_security` alert, or it closes the
connection) and the profile also lists suites or groups the simulator cannot
send (CBC, static RSA, DHE, FFDHE, ...), the result is reported as
`inconclusive: true` with `success: false` and an explanation naming the
unemulated offers, instead of claiming the client cannot connect.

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
`key_exchange`. `minDhBits`/`maxDhBits` are not applied: the simulator never
negotiates finite-field DH.
