CREATE TABLE IF NOT EXISTS protocols (
    protocol_id BIGSERIAL PRIMARY KEY,
    scan_id BIGINT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
    protocol_name VARCHAR(20) NOT NULL,
    enabled BOOLEAN NOT NULL,
    preferred BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE INDEX IF NOT EXISTS idx_protocols_scan ON protocols(scan_id);
