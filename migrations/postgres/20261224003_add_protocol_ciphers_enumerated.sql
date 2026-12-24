-- Record whether a protocol's cipher suites were enumerated. A protocol whose
-- enumeration accepted no suite stores no cipher_suites row, the same as one
-- that was never enumerated; history comparisons need to tell them apart to
-- report the suites an address stopped accepting.
-- Existing rows keep FALSE: older scans did not record it, so a scan without
-- cipher rows still reads as not enumerated.
ALTER TABLE protocols ADD COLUMN IF NOT EXISTS ciphers_enumerated BOOLEAN NOT NULL DEFAULT FALSE;
