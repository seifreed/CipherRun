# cipherrun-worker

Standalone database-backed scan worker. It delegates execution to the same
queue, lease, retry, and webhook implementation used by the main binary.

On SIGTERM or SIGINT the worker waits up to `shutdown_grace_seconds` (API
config, default 30) for running scans, then cancels them and returns their
jobs to the queue without spending an attempt. Each scan attempt is capped by
`max_scan_duration_seconds` (default 3600) and fails with a retried timeout
when it runs longer.
