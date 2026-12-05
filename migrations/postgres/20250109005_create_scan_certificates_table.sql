CREATE TABLE IF NOT EXISTS scan_certificates (
    id BIGSERIAL PRIMARY KEY,
    scan_id BIGINT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
    cert_id BIGINT NOT NULL REFERENCES certificates(cert_id) ON DELETE CASCADE,
    chain_position INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scan_certs ON scan_certificates(scan_id, chain_position);
