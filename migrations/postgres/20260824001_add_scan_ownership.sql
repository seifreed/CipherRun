ALTER TABLE scans ADD COLUMN IF NOT EXISTS principal_id VARCHAR(255);
ALTER TABLE scans ADD COLUMN IF NOT EXISTS tenant_id VARCHAR(255);
ALTER TABLE scans ADD COLUMN IF NOT EXISTS created_by_key_id VARCHAR(255);

CREATE INDEX IF NOT EXISTS idx_scans_owner ON scans(principal_id, tenant_id, scan_timestamp DESC);
