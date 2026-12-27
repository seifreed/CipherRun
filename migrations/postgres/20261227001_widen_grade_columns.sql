-- Grades are written as the rating prints them, and `Unverified` (a scan
-- whose certificate could not be retrieved, so trust is unknown) is longer
-- than the five characters the grade columns allowed: storing such a scan
-- failed. Store grades as text, as the analytics tables already do. SQLite
-- does not enforce VARCHAR lengths, so its schema needs no change.
ALTER TABLE scans ALTER COLUMN overall_grade TYPE TEXT;
ALTER TABLE ratings ALTER COLUMN grade TYPE TEXT;
