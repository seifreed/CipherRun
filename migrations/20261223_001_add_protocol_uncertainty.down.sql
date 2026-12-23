-- Remove the protocol uncertainty flags.
ALTER TABLE protocols DROP COLUMN cipher_list_incomplete;
ALTER TABLE protocols DROP COLUMN inconclusive;
