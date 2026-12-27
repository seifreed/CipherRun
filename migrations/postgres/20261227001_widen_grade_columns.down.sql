-- Restore the five-character grade columns. Grades that do not fit
-- (`Unverified`) become NULL, an unrated scan.
ALTER TABLE scans ALTER COLUMN overall_grade TYPE VARCHAR(5)
    USING CASE WHEN length(overall_grade) <= 5 THEN overall_grade END;
ALTER TABLE ratings ALTER COLUMN grade TYPE VARCHAR(5)
    USING CASE WHEN length(grade) <= 5 THEN grade END;
