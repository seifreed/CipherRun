#!/usr/bin/env bash
#
# Refresh data/ct_log_list.json, the Certificate Transparency log list CipherRun
# embeds (include_str!) to name the logs of the SCTs it reports.
#
# Source: Google's v3 "all logs" list, a superset of log_list.json that keeps
# retired and rejected logs, so SCTs in older certificates still resolve. Both
# RFC 6962 logs ("logs") and static-CT-API logs ("tiled_logs") are used.
#
# Usage:
#   ./scripts/update-ct-log-list.sh
#
# Requirements: curl, python3, shasum or sha256sum. Rebuild afterwards.

set -euo pipefail

source_url="https://www.gstatic.com/ct/log_list/v3/all_logs_list.json"
data_dir="$(cd "$(dirname "$0")/.." && pwd)/data"
out="${data_dir}/ct_log_list.json"
manifest="${data_dir}/ct_log_list.meta.json"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

echo "Downloading ${source_url} ..." >&2
curl --fail --silent --show-error --location --max-time 60 -o "$work/list.json" "$source_url"

# Refuse anything that is not a v3 list with at least one named log.
log_count="$(python3 -I - "$work/list.json" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as handle:
    data = json.load(handle)
logs = [
    log
    for operator in data["operators"]
    for log in operator.get("logs", []) + operator.get("tiled_logs", [])
    if log.get("log_id") and log.get("description")
]
if not data.get("version") or not logs:
    sys.exit("not a v3 CT log list with named logs")
print(len(logs))
PY
)"

mv "$work/list.json" "$out"
if command -v shasum >/dev/null 2>&1; then
  digest="$(shasum -a 256 "$out" | awk '{print $1}')"
else
  digest="$(sha256sum "$out" | awk '{print $1}')"
fi
list_timestamp="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["log_list_timestamp"])' "$out")"
printf '{\n  "schema_version": 1,\n  "source": "%s",\n  "log_list_timestamp": "%s",\n  "generated_at": "%s",\n  "log_count": %s,\n  "sha256": "%s"\n}\n' \
  "$source_url" "$list_timestamp" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$log_count" "$digest" > "$manifest"
echo "Wrote ${log_count} logs to ${out} and its manifest to ${manifest}" >&2
