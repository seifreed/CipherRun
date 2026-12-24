#!/usr/bin/env bash
# Generate data/debian_blacklist.bin from Debian's openssl-blacklist packages.
#
# CVE-2008-0166: Debian OpenSSL 0.9.8c-1 to 0.9.8g-9 (2006-2008) seeded its
# PRNG from the process ID alone, so only 32768 keys exist per key size,
# architecture and RNG state. Debian's openssl-blacklist 0.5-3 lists every such
# RSA key of 1024 and 2048 bits (openssl-blacklist) and 512 and 4096 bits
# (openssl-blacklist-extra), for the be32, le32 and le64 architectures and the
# rnd, nornd and noreadrnd states: 294912 keys per size. Each entry is the
# last 80 bits (hex characters 21-40) of the SHA-1 of the `Modulus=<HEX>\n`
# line `openssl rsa -noout -modulus` prints, which is what `openssl-vulnkey`
# checks.
#
# The four lists hold 1179648 entries; at 80 bits each they would not fit in a
# crates.io package (10 MB limit). The embedded table keeps the first 48 of
# the 80 bits Debian stores (SHA-1 bytes 10-15): a random RSA key then
# matches by chance with probability 1179648 / 2^48, about 4e-9.
#
# Format (big-endian): 65536 u16 bucket counts, one per value of the first 16
# bits of the 48-bit key, then every key's last 32 bits, sorted, bucket after
# bucket. src/vulnerabilities/debian_keys.rs reads it with include_bytes!.
#
# Source: Ubuntu archive pool (Debian removed the package after squeeze); the
# .deb SHA-256 digests are pinned below. Their lists were cross-checked equal
# to the orig tarball openssl-blacklist_0.5.orig.tar.gz (SHA-256
# d194cafbbad9ba10b6dd1721ee241c1a645552d206203f764fe4f059b29175bb, listed in
# the Kees Cook-signed openssl-blacklist_0.5-3.dsc) after debian/rules'
# `cut -d ' ' -f 5 | cut -b21-`. The packages are GPL-3 (Canonical Ltd.).
#
# The .debs are read in memory (ar + tar.bz2 parsed by Python's standard
# library); nothing from them is extracted to disk.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
out="$root/data/debian_blacklist.bin"
manifest="$root/data/debian_blacklist.meta.json"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

pool="http://archive.ubuntu.com/ubuntu/pool/main/o/openssl-blacklist"
debs=(
  "openssl-blacklist_0.5-3_all.deb bad2a36f3510d42f65a8adfd1bf8d3654b95913e72153e12fcacc39a7547c0c2"
  "openssl-blacklist-extra_0.5-3_all.deb d67924fd9e342ab7a35af432d93b1253c986bec6f00b7a7d26dc3fad615cd2ba"
)

sha256() {
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    sha256sum "$1" | awk '{print $1}'
  fi
}

paths=()
for entry in "${debs[@]}"; do
  read -r name digest <<<"$entry"
  echo "Downloading $pool/$name ..." >&2
  curl -fsSL --proto '=http,https' -o "$work/$name" "$pool/$name"
  actual="$(sha256 "$work/$name")"
  if [[ "$actual" != "$digest" ]]; then
    echo "SHA-256 mismatch for $name: expected $digest, got $actual" >&2
    exit 1
  fi
  paths+=("$work/$name")
done

count="$(python3 -I - "$out" "${paths[@]}" <<'PY'
import io, re, sys, tarfile

out, debs = sys.argv[1], sys.argv[2:]
LIST = re.compile(r"^\./usr/share/openssl-blacklist/blacklist\.RSA-(512|1024|2048|4096)$")

def ar_members(data):
    if data[:8] != b"!<arch>\n":
        raise SystemExit("not an ar archive")
    pos = 8
    while pos + 60 <= len(data):
        header = data[pos:pos + 60]
        name = header[:16].decode("ascii").strip().rstrip("/")
        size = int(header[48:58].decode("ascii").strip())
        yield name, data[pos + 60:pos + 60 + size]
        pos += 60 + size + (size & 1)

keys, sizes = set(), set()
for deb in debs:
    with open(deb, "rb") as handle:
        members = dict(ar_members(handle.read()))
    with tarfile.open(fileobj=io.BytesIO(members["data.tar.bz2"]), mode="r:bz2") as tar:
        for member in tar.getmembers():
            match = LIST.match(member.name)
            if not match or not member.isfile():
                continue
            sizes.add(match.group(1))
            for line in tar.extractfile(member).read().decode("ascii").splitlines():
                if not line or line.startswith("#"):
                    continue
                if not re.fullmatch(r"[0-9a-f]{20}", line):
                    raise SystemExit(f"unexpected blacklist line in {member.name}: {line!r}")
                keys.add(bytes.fromhex(line[:12]))

if sizes != {"512", "1024", "2048", "4096"}:
    raise SystemExit(f"missing key sizes: found {sorted(sizes)}")

ordered = sorted(keys)
counts = [0] * 65536
for key in ordered:
    counts[int.from_bytes(key[:2], "big")] += 1
with open(out, "wb") as handle:
    handle.write(b"".join(count.to_bytes(2, "big") for count in counts))
    handle.write(b"".join(key[2:] for key in ordered))
print(len(ordered))
PY
)"
echo "Wrote $count keys to $out" >&2

generated_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
digest="$(sha256 "$out")"
cat > "$manifest" <<JSON
{
  "schema_version": 2,
  "source": "Debian openssl-blacklist and openssl-blacklist-extra 0.5-3",
  "source_urls": [
    "$pool/openssl-blacklist_0.5-3_all.deb",
    "$pool/openssl-blacklist-extra_0.5-3_all.deb"
  ],
  "source_sha256": {
    "openssl-blacklist_0.5-3_all.deb": "bad2a36f3510d42f65a8adfd1bf8d3654b95913e72153e12fcacc39a7547c0c2",
    "openssl-blacklist-extra_0.5-3_all.deb": "d67924fd9e342ab7a35af432d93b1253c986bec6f00b7a7d26dc3fad615cd2ba"
  },
  "rsa_key_sizes": [512, 1024, 2048, 4096],
  "key": "first 48 of the last 80 bits of SHA-1(\"Modulus=<uppercase hex>\\\\n\")",
  "generated_at": "$generated_at",
  "key_count": $count,
  "sha256": "$digest"
}
JSON
echo "Wrote traceability manifest to $manifest" >&2
