-- Remove the per-address protocol, cipher suite and rating rows and the
-- endpoint columns.
DELETE FROM protocols WHERE endpoint IS NOT NULL;
DELETE FROM cipher_suites WHERE endpoint IS NOT NULL;
DELETE FROM ratings WHERE endpoint IS NOT NULL;
ALTER TABLE protocols DROP COLUMN endpoint;
ALTER TABLE cipher_suites DROP COLUMN endpoint;
ALTER TABLE ratings DROP COLUMN endpoint;
