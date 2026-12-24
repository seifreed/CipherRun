-- Remove the cipher enumeration flag.
ALTER TABLE protocols DROP COLUMN IF EXISTS ciphers_enumerated;
