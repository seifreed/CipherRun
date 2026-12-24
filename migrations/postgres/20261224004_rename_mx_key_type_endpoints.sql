-- Name the other key types' chains of an MX host as every other endpoint's:
-- `<host> RSA` and `<host> (<address>) RSA`, like `RSA` and `<address> RSA`
-- of a scanned target, instead of `<host> RSA certificate`. No other stored
-- endpoint label ends in " certificate".
UPDATE scan_certificates
SET endpoint = substr(endpoint, 1, length(endpoint) - 12)
WHERE endpoint LIKE '% certificate';
