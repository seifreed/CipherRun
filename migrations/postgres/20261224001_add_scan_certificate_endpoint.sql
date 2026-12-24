-- Record which scanned endpoint served each certificate chain. A multi-IP
-- scan stores the chain of every address (endpoint = the address) and a
-- --mx scan the chain of every MX host (endpoint = `host` or
-- `host (address)`), besides the scan's representative chain.
-- NULL marks the representative chain, which is every row stored before.
ALTER TABLE scan_certificates ADD COLUMN IF NOT EXISTS endpoint TEXT;
