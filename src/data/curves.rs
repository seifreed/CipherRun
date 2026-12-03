// Elliptic Curves Parser - Parses curves-mapping.txt

use crate::Result;
use crate::error::TlsError;
use std::collections::HashMap;
use std::sync::Arc;

/// Get the global curves database
///
/// Returns the database if already initialized, or initializes it on first call.
/// Returns an error if the embedded database is malformed.
pub fn curves_db() -> Result<Arc<CurvesDatabase>> {
    cached_curves_db(&CURVES_DB)
}

fn cached_curves_db(
    result: &std::result::Result<Arc<CurvesDatabase>, String>,
) -> Result<Arc<CurvesDatabase>> {
    result
        .as_ref()
        .map(Arc::clone)
        .map_err(|error| TlsError::Other(error.clone()))
}

fn cache_curves_db(
    result: Result<CurvesDatabase>,
) -> std::result::Result<Arc<CurvesDatabase>, String> {
    result
        .map(Arc::new)
        .map_err(|error| format!("Failed to load embedded curves database: {error}"))
}

/// Cached embedded curves database.
pub static CURVES_DB: std::sync::LazyLock<std::result::Result<Arc<CurvesDatabase>, String>> =
    std::sync::LazyLock::new(|| cache_curves_db(CurvesDatabase::load()));

/// Elliptic curve information
#[derive(Debug, Clone)]
pub struct EllipticCurve {
    /// Curve ID (hex)
    pub id: String,
    /// Short name
    pub short_name: String,
    /// Full name
    pub full_name: String,
    /// Bits of security
    pub bits: Option<u16>,
    /// Post-quantum
    pub post_quantum: bool,
    /// Hybrid (classical + PQ)
    pub hybrid: bool,
    /// Vulnerable to quantum attack (Shor's algorithm breaks classical ECDH/DH)
    pub quantum_vulnerable: bool,
}

/// Database of elliptic curves
pub struct CurvesDatabase {
    /// Map from ID to curve
    by_id: HashMap<String, EllipticCurve>,
    /// Map from short name to curve
    by_name: HashMap<String, EllipticCurve>,
}

impl CurvesDatabase {
    /// Load curves database from embedded data
    pub fn load() -> Result<Self> {
        let data = include_str!("../../data/curves-mapping.txt");
        Self::parse(data)
    }

    /// Create an empty database (fallback for loading errors)
    pub fn empty() -> Self {
        Self {
            by_id: HashMap::new(),
            by_name: HashMap::new(),
        }
    }

    /// Parse curves-mapping.txt format
    /// Format: 0xHH,0xHH - ShortName  FullName
    pub fn parse(data: &str) -> Result<Self> {
        let mut by_id = HashMap::new();
        let mut by_name = HashMap::new();

        for (line_num, line) in data.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }

            let curve = Self::parse_line(line).map_err(|e| TlsError::ParseError {
                message: format!("Invalid curve mapping line {}: {}", line_num + 1, e),
            })?;
            if by_id.insert(curve.id.clone(), curve.clone()).is_some() {
                return Err(TlsError::ParseError {
                    message: format!("Duplicate curve ID on line {}", line_num + 1),
                });
            }
            if by_name
                .insert(curve.short_name.to_lowercase(), curve.clone())
                .is_some()
            {
                return Err(TlsError::ParseError {
                    message: format!("Duplicate curve name on line {}", line_num + 1),
                });
            }
        }

        Ok(Self { by_id, by_name })
    }

    /// Parse a single line
    fn parse_line(line: &str) -> Result<EllipticCurve> {
        let (id, names) = line.split_once(" - ").ok_or_else(|| TlsError::ParseError {
            message: "Invalid format".to_string(),
        })?;

        let id = Self::normalize_curve_id(id)?;

        let mut names = names.split_whitespace();
        let short_name = names
            .next()
            .ok_or_else(|| TlsError::ParseError {
                message: "Invalid format: missing curve name".to_string(),
            })?
            .to_string();
        let full_name = names.collect::<Vec<_>>().join(" ");

        let bits = Self::extract_bits(&short_name, &full_name);
        let post_quantum = Self::is_post_quantum(&short_name);
        let hybrid = Self::is_hybrid(&short_name);
        let quantum_vulnerable = !post_quantum && !hybrid;

        Ok(EllipticCurve {
            id,
            short_name,
            full_name,
            bits,
            post_quantum,
            hybrid,
            quantum_vulnerable,
        })
    }

    fn normalize_curve_id(id: &str) -> Result<String> {
        let id = id.trim().replace("0x", "").replace(",", "").to_lowercase();
        if id.len() != 4 || !id.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(TlsError::ParseError {
                message: "Invalid format: invalid curve ID".to_string(),
            });
        }
        Ok(id)
    }

    /// Extract security bits from curve name
    fn extract_bits(short_name: &str, full_name: &str) -> Option<u16> {
        // Special cases for modern curves
        if short_name.contains("X25519") || short_name.contains("25519") {
            Some(256)
        } else if short_name.contains("X448") || short_name.contains("448") {
            Some(448)
        } else if short_name.contains("256") || full_name.contains("256") {
            Some(256)
        } else if short_name.contains("384") || full_name.contains("384") {
            Some(384)
        } else if short_name.contains("521") || full_name.contains("521") {
            Some(521)
        } else if short_name.contains("192") {
            Some(192)
        } else if short_name.contains("224") {
            Some(224)
        } else if short_name.contains("512") {
            Some(512)
        } else {
            None
        }
    }

    /// Check if post-quantum curve
    fn is_post_quantum(name: &str) -> bool {
        name.to_lowercase().contains("mlkem")
            || name.to_lowercase().contains("kyber")
            || name.to_lowercase().contains("ntru")
    }

    /// Check if hybrid curve (case-insensitive)
    fn is_hybrid(name: &str) -> bool {
        let lower = name.to_lowercase();
        (lower.contains("mlkem") || lower.contains("kyber"))
            && (lower.contains("x25519") || lower.contains("secp"))
    }

    /// Get curve by ID
    pub fn get_by_id(&self, id: &str) -> Option<&EllipticCurve> {
        self.by_id.get(&id.to_lowercase())
    }

    /// Get curve by name
    pub fn get_by_name(&self, name: &str) -> Option<&EllipticCurve> {
        self.by_name.get(&name.to_lowercase())
    }

    /// Get recommended curves (strong, modern)
    pub fn recommended_curves(&self) -> Vec<&EllipticCurve> {
        self.by_id
            .values()
            .filter(|c| {
                matches!(c.bits, Some(b) if b >= 256)
                    && (c.short_name.contains("X25519")
                        || c.short_name.contains("X448")
                        || c.short_name.contains("secp384r1")
                        || c.short_name.contains("secp256r1"))
            })
            .collect()
    }

    /// Get curve count
    pub fn count(&self) -> usize {
        self.by_id.len()
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_curve_line() {
        let line = "0x00,0x1d - X25519  Curve25519";
        let curve = CurvesDatabase::parse_line(line).expect("test assertion should succeed");

        assert_eq!(curve.id, "001d");
        assert_eq!(curve.short_name, "X25519");
        assert_eq!(curve.bits, Some(256));
    }

    #[test]
    fn test_parse_curve_line_x448_bits() {
        let line = "0x00,0x1e - X448  X448";
        let curve = CurvesDatabase::parse_line(line).expect("test assertion should succeed");
        assert_eq!(curve.bits, Some(448));
        assert!(!curve.post_quantum);
        assert!(!curve.hybrid);
    }

    #[test]
    fn test_post_quantum_detection() {
        assert!(CurvesDatabase::is_post_quantum("MLKEM768"));
        assert!(CurvesDatabase::is_hybrid("X25519MLKEM768"));
        assert!(!CurvesDatabase::is_post_quantum("X25519"));
    }

    #[test]
    fn test_quantum_vulnerable_flag() {
        let data = "0x00,0x1d - X25519  Curve25519\n0x11,0xec - X25519MLKEM768  X25519MLKEM768";
        let db = CurvesDatabase::parse(data).expect("test assertion should succeed");

        let x25519 = db.get_by_name("x25519").expect("x25519 should exist");
        assert!(x25519.quantum_vulnerable, "X25519 is quantum-vulnerable");

        let hybrid = db
            .get_by_name("x25519mlkem768")
            .expect("hybrid should exist");
        assert!(
            !hybrid.quantum_vulnerable,
            "X25519MLKEM768 is not quantum-vulnerable"
        );
    }

    #[test]
    fn test_load_database() {
        let db = curves_db().expect("embedded curves database should load");
        assert!(db.count() > 10);
    }

    #[test]
    fn test_embedded_database_errors_are_cached_and_exposed() {
        let failed = cache_curves_db(CurvesDatabase::parse("invalid"));
        assert!(
            failed
                .as_ref()
                .is_err_and(|error| error.contains("Failed to load embedded curves database"))
        );
        assert!(cached_curves_db(&failed).is_err());
    }

    #[test]
    fn test_empty_database_fallback() {
        let db = CurvesDatabase::empty();

        assert_eq!(db.count(), 0);
        assert!(db.recommended_curves().is_empty());
    }

    #[test]
    fn test_parse_database_ignores_empty_and_comment_lines() {
        let db = CurvesDatabase::parse("\n# curves\n0x00,0x1d - X25519 Curve25519\n")
            .expect("empty lines and comments should be ignored");

        assert_eq!(db.count(), 1);
        assert!(db.get_by_name("x25519").is_some());
    }

    #[test]
    fn test_parse_database_rejects_invalid_entries() {
        for (data, expected) in [
            (
                "0x00,0x1d - X25519  Curve25519\ninvalid",
                "Invalid curve mapping line 2",
            ),
            (
                "0x00,0x1d - X25519  Curve25519\n0x00,0x1d - X448  X448",
                "Duplicate curve ID on line 2",
            ),
            (
                "0x00,0x1d - X25519  Curve25519\n0x00,0x1e - x25519  Duplicate",
                "Duplicate curve name on line 2",
            ),
        ] {
            let err = CurvesDatabase::parse(data)
                .err()
                .expect("invalid database should fail");

            assert!(err.to_string().contains(expected), "{data}");
        }
    }

    #[test]
    fn test_recommended_curves() {
        let db = curves_db().expect("embedded curves database should load");
        let recommended = db.recommended_curves();

        assert!(!recommended.is_empty());
        for curve in recommended {
            assert!(curve.bits.unwrap_or(0) >= 256);
        }
    }

    #[test]
    fn test_parse_curve_line_rejects_invalid_lines() {
        for (line, expected) in [
            ("invalid", "Invalid format"),
            ("0xGG,0x1d - X25519  Curve25519", "invalid curve ID"),
            ("0x00,0x1d - ", "missing curve name"),
        ] {
            let err = CurvesDatabase::parse_line(line).expect_err("should fail");
            assert!(err.to_string().contains(expected), "{line}");
        }
    }

    #[test]
    fn test_get_by_id_normalizes_case() {
        let data = "0x00,0x1d - X25519  Curve25519";
        let db = CurvesDatabase::parse(data).expect("test assertion should succeed");
        assert!(db.get_by_id("001D").is_some());
        assert!(db.get_by_id("001d").is_some());
    }
}
