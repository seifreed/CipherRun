CREATE TABLE IF NOT EXISTS scans (
    scan_id BIGSERIAL PRIMARY KEY,
    target_hostname VARCHAR(255) NOT NULL,
    target_port INTEGER NOT NULL DEFAULT 443,
    scan_timestamp TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    overall_grade VARCHAR(5),
    overall_score INTEGER,
    scan_duration_ms BIGINT,
    scanner_version VARCHAR(50)
);

CREATE INDEX IF NOT EXISTS idx_scans_composite ON scans(target_hostname, target_port, scan_timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_scans_timestamp ON scans(scan_timestamp DESC);
