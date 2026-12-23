#!/usr/bin/env bash
# Generate the EC certificate fixtures in fixtures/certificates/public-key/:
# self-signed certificates whose SubjectPublicKeyInfo carries a named curve
# (prime256v1, secp384r1, secp521r1, secp256k1) or, for
# ec-explicit-prime256v1.der, explicit prime256v1 parameters (RFC 5480 requires
# a named curve, so parsers must not report a curve for it).
#
# Keys are fresh on every run, so the DER bytes change but the properties the
# tests check (key type, curve OID or explicit parameters, ecdsa-with-SHA256
# signature, 100-year validity) do not. Usage:
#   scripts/gen_ec_public_key_fixtures.sh [output-dir]
set -euo pipefail

out="${1:-$(cd "$(dirname "$0")/.." && pwd)/fixtures/certificates/public-key}"
mkdir -p "$out"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# generate <file stem> <subject CN> <curve> <named_curve|explicit>
generate() {
  openssl req -x509 -newkey ec \
    -pkeyopt "ec_paramgen_curve:$3" -pkeyopt "ec_param_enc:$4" \
    -nodes -sha256 -days 36500 -subj "/CN=$2" \
    -keyout "$work/$1.key" -outform DER -out "$out/$1.der"
  echo "wrote $out/$1.der" >&2
}

for curve in prime256v1 secp384r1 secp521r1 secp256k1; do
  generate "ec-$curve" "$curve.example" "$curve" named_curve
done
generate ec-explicit-prime256v1 explicit.example prime256v1 explicit
