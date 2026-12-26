-- Record the chains of another key type a scan could not ask for: the
-- handshake offering only that key type's signature schemes failed (reset,
-- silence), so whether the server serves such a chain is unknown. Labelled
-- as scan_certificates.endpoint labels the chains a scan got (`RSA`,
-- `<address> RSA`, `<host> RSA`, `<host> (<address>) RSA`); comparisons do
-- not read a chain listed here as added or no longer served.
CREATE TABLE IF NOT EXISTS scan_unprobed_certificate_chains (
    scan_id INTEGER NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
    endpoint TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scan_unprobed_certificate_chains_scan
    ON scan_unprobed_certificate_chains(scan_id);
