#!/usr/bin/env bash
set -euo pipefail

root_contract="src/core_contract.rs"
core_contract="crates/cipherrun-core/src/lib.rs"

if ! diff -u "$root_contract" <(sed '1{/^#!\[cfg_attr(all(coverage_nightly, test), feature(coverage_attribute))\]$/d;}' "$core_contract"); then
    echo "${root_contract} and ${core_contract} shared contract content must remain identical" >&2
    exit 1
fi
printf 'core contract sources are synchronized\n'
