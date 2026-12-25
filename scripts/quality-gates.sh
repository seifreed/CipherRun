#!/usr/bin/env bash
set -euo pipefail

cargo fmt --all --check
scripts/check-core-contract-sync.sh
scripts/check-cli-contract-sync.sh
scripts/check-data-contract-sync.sh
scripts/check-probes-contract-sync.sh
scripts/check-server-contract-sync.sh
scripts/check-protocol-contract-sync.sh
scripts/check-worker-package.sh
scripts/check-policy-contract-sync.sh
scripts/validate-rule-pack-provenance.sh
scripts/validate-trust-store-provenance.sh
scripts/check-stable-contracts.sh
# The release workflow publishes every workspace crate at the release tag's
# version, so a member left at an older version would be skipped as already
# published and its changes would never ship.
workspace_versions="$(cargo metadata --no-deps --format-version 1 --locked |
    jq -r '[.packages[] | "\(.name) \(.version)"] | .[]')"
if [[ "$(awk '{print $2}' <<<"$workspace_versions" | sort -u | wc -l)" -ne 1 ]]; then
    echo "Workspace crates must share one version:" >&2
    echo "$workspace_versions" >&2
    exit 1
fi
# Every workspace crate (worker and policy included). Unused dependencies are
# errors through `[workspace.lints.cargo] unused_dependencies = "deny"`:
# Cargo reports them from the manifest, so `-D warnings` alone does not fail.
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
RUST_TEST_THREADS="${RUST_TEST_THREADS:-1}" cargo test --all-features --locked
RUSTDOCFLAGS="-D warnings" cargo doc --all-features --no-deps --locked
cargo audit
cargo deny check
cargo package -p cipherrun-core --locked --allow-dirty
cargo package -p cipherrun-cli --locked --allow-dirty
cargo package -p cipherrun-data --locked --allow-dirty
cargo package -p cipherrun-probes --locked --allow-dirty
cargo package -p cipherrun-server --locked --allow-dirty
cargo package -p cipherrun-policy --locked --allow-dirty
cargo package -p cipherrun-protocol --locked --allow-dirty
cargo package -p cipherrun --locked --allow-dirty
cargo install --path . --locked --root target/install-smoke --force

# Keep the declared MSRV and the supported feature surfaces (library, binaries
# and tests) compiling and warning-free.
cargo +1.100 check --all-targets --locked
# Clippy denies warnings in every reduced build too: code used only behind a
# feature must be gated with it, or it is dead code in the other builds. A
# dependency used only behind a feature must be optional and enabled by it, or
# the unused_dependencies manifest lint fails the reduced build.
for features in "" api email monitoring ct pqc "ct,pqc" db-sqlite db-postgres \
    rustls openssl-legacy otel; do
    cargo clippy --all-targets --no-default-features --features "$features" --locked -- -D warnings
done
cargo clippy --all-targets --locked -- -D warnings

# The release workflow installs cargo-semver-checks. Local runs remain usable
# without downloading another tool.
if command -v cargo-semver-checks >/dev/null 2>&1; then
    rm -rf target/package
    cargo semver-checks check-release
fi
