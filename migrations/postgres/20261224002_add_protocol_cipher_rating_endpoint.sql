-- Record which address of a multi-IP scan each protocol, cipher suite and
-- rating row describes. Every reached address stores its own protocols,
-- cipher suites and overall rating (category `overall`, with its grade),
-- besides the worst-case aggregate the scan reports, so history comparisons
-- see a backend change the aggregate masks.
-- NULL marks the aggregate rows, which is every row stored before.
ALTER TABLE protocols ADD COLUMN IF NOT EXISTS endpoint TEXT;
ALTER TABLE cipher_suites ADD COLUMN IF NOT EXISTS endpoint TEXT;
ALTER TABLE ratings ADD COLUMN IF NOT EXISTS endpoint TEXT;
