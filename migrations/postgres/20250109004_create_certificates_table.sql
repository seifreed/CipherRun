CREATE TABLE IF NOT EXISTS certificates (
    cert_id BIGSERIAL PRIMARY KEY,
    fingerprint_sha256 VARCHAR(95) NOT NULL UNIQUE,
    subject TEXT NOT NULL,
    issuer TEXT NOT NULL,
    serial_number VARCHAR(255),
    not_before TIMESTAMPTZ NOT NULL,
    not_after TIMESTAMPTZ NOT NULL,
    signature_algorithm VARCHAR(100),
    public_key_algorithm VARCHAR(100),
    public_key_size INTEGER,
    san_domains TEXT,
    is_ca BOOLEAN NOT NULL DEFAULT FALSE,
    key_usage TEXT,
    extended_key_usage TEXT,
    der_bytes BYTEA,
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_cert_fingerprint ON certificates(fingerprint_sha256);
CREATE INDEX IF NOT EXISTS idx_cert_expiry ON certificates(not_after);
