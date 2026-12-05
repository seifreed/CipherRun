CREATE TABLE IF NOT EXISTS ratings (
    rating_id BIGSERIAL PRIMARY KEY,
    scan_id BIGINT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
    category VARCHAR(50) NOT NULL,
    score INTEGER NOT NULL,
    grade VARCHAR(5),
    rationale TEXT
);

CREATE INDEX IF NOT EXISTS idx_rating_scan ON ratings(scan_id);
