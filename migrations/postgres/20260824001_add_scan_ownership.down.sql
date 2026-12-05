DROP INDEX IF EXISTS idx_scans_owner;
ALTER TABLE scans DROP COLUMN IF EXISTS created_by_key_id;
ALTER TABLE scans DROP COLUMN IF EXISTS tenant_id;
ALTER TABLE scans DROP COLUMN IF EXISTS principal_id;
