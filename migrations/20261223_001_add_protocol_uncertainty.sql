-- Record protocol tests that ended inconclusive and cipher lists that failed
-- probes may have left incomplete. History comparisons leave them out instead
-- of reading them as a disabled protocol or removed cipher suites.
-- Existing rows keep FALSE: older scans did not record either condition.
ALTER TABLE protocols ADD COLUMN inconclusive BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE protocols ADD COLUMN cipher_list_incomplete BOOLEAN NOT NULL DEFAULT FALSE;
