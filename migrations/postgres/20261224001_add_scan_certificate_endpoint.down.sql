-- Remove the per-endpoint certificate chains and the endpoint column.
DELETE FROM scan_certificates WHERE endpoint IS NOT NULL;
ALTER TABLE scan_certificates DROP COLUMN IF EXISTS endpoint;
