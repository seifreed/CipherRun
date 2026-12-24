// SSH Config PQC Scanner — parses sshd_config for quantum-vulnerable algorithms

use super::ssh_algorithms::{is_ssh_pqc_hostkey, is_ssh_pqc_kex};
use crate::Result;
use serde::{Deserialize, Serialize};
use std::path::Path;

const MAX_SSH_CONFIG_BYTES: u64 = 1024 * 1024;

/// sshd's built-in KexAlgorithms list in OpenSSH 10.0 (sshd_config(5)), the
/// list in force when the config has no KexAlgorithms line. OpenSSH 9.9 added
/// mlkem768x25519-sha256 and 10.0 made it the first default; 9.0 made
/// sntrup761x25519-sha512 the default (OpenSSH release notes).
const OPENSSH_DEFAULT_KEX: &[&str] = &[
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
    "diffie-hellman-group-exchange-sha256",
    "diffie-hellman-group16-sha512",
    "diffie-hellman-group18-sha512",
    "diffie-hellman-group14-sha256",
];

const DEFAULT_KEX_ASSUMPTION: &str = "No KexAlgorithms line: this result assumes the OpenSSH 10.0 default (mlkem768x25519-sha256 first; sntrup761x25519-sha512 is the default since OpenSSH 9.0, older releases have no post-quantum default). Verify the effective list with `sshd -T | grep -i kexalgorithms`.";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshScanResult {
    pub path: String,
    pub quantum_vulnerable: Vec<String>,
    pub pqc_safe: Vec<String>,
    pub score: u8,
    pub recommendations: Vec<String>,
}

pub struct SshScanner;

impl SshScanner {
    pub fn scan(path: &Path) -> Result<SshScanResult> {
        let size = std::fs::metadata(path)?.len();
        if size > MAX_SSH_CONFIG_BYTES {
            return Err(crate::TlsError::InvalidInput {
                message: format!(
                    "SSH config '{}' is too large: {} bytes (max {})",
                    path.display(),
                    size,
                    MAX_SSH_CONFIG_BYTES
                ),
            });
        }

        let content = std::fs::read_to_string(path)?;
        let mut vulnerable = Vec::new();
        let mut safe = Vec::new();
        let mut recommendations = Vec::new();
        let mut kex_line_seen = false;

        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with('#') || trimmed.is_empty() {
                continue;
            }
            let directive = trimmed.split_whitespace().next().unwrap_or_default();

            // Classical KEX algorithms (quantum-vulnerable)
            if directive.eq_ignore_ascii_case("kexalgorithms") {
                kex_line_seen = true;
                for alg in extract_algorithms(trimmed) {
                    let Some(alg) = enabled_algorithm(&alg) else {
                        continue;
                    };
                    if is_ssh_pqc_kex(&alg) {
                        safe.push(alg);
                    } else {
                        vulnerable.push(alg);
                    }
                }
            }

            // Host key types
            if directive.eq_ignore_ascii_case("hostkeyalgorithms")
                || directive.eq_ignore_ascii_case("pubkeyacceptedalgorithms")
            {
                for alg in extract_algorithms(trimmed) {
                    let Some(alg) = enabled_algorithm(&alg) else {
                        continue;
                    };
                    if is_ssh_pqc_hostkey(&alg) {
                        safe.push(alg);
                    } else {
                        // Every classical host-key signature scheme — RSA, ECDSA,
                        // Ed25519, DSA — is broken by Shor's algorithm. Only the
                        // PQC schemes above are safe; everything else is
                        // quantum-vulnerable (previously Ed25519/DSA were silently
                        // dropped, scoring a PQC-kex + ssh-ed25519 config 100/100).
                        vulnerable.push(alg);
                    }
                }
            }
        }

        if !kex_line_seen {
            tracing::debug!(event = "pqc.ssh_config.default_kex_assumed", path = %path.display(), "no KexAlgorithms line; assuming the OpenSSH default");
            recommendations.push(DEFAULT_KEX_ASSUMPTION.to_string());
            for alg in OPENSSH_DEFAULT_KEX {
                if is_ssh_pqc_kex(alg) {
                    safe.push((*alg).to_string());
                } else {
                    vulnerable.push((*alg).to_string());
                }
            }
        }

        if safe.is_empty() {
            recommendations.push(
                "Add mlkem768x25519-sha256 (OpenSSH 9.9+) or sntrup761x25519-sha512@openssh.com (OpenSSH 8.5+) to KexAlgorithms.".to_string(),
            );
        } else if !vulnerable.is_empty() {
            recommendations.push(format!(
                "Remove classical-only algorithms ({}) from KexAlgorithms/HostKeyAlgorithms to complete the PQC transition.",
                vulnerable.join(", ")
            ));
        }

        let score = if safe.is_empty() {
            0u8
        } else if vulnerable.is_empty() {
            100
        } else {
            50
        };

        Ok(SshScanResult {
            path: path.display().to_string(),
            quantum_vulnerable: vulnerable,
            pqc_safe: safe,
            score,
            recommendations,
        })
    }
}

fn extract_algorithms(line: &str) -> Vec<String> {
    line.split_once(char::is_whitespace)
        .map(|x| x.1)
        .unwrap_or("")
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn enabled_algorithm(alg: &str) -> Option<String> {
    let alg = alg.trim();
    if alg.starts_with('-') {
        return None;
    }

    Some(alg.trim_start_matches(['+', '^']).to_string())
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn scan_config(config: &str) -> SshScanResult {
        let mut f = tempfile::NamedTempFile::new().expect("create temp file");
        write!(f, "{config}").expect("write config");
        SshScanner::scan(f.path()).expect("scan should succeed")
    }

    #[test]
    fn test_extract_algorithms() {
        let algs = extract_algorithms("KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256");
        assert_eq!(algs, vec!["curve25519-sha256", "ecdh-sha2-nistp256"]);
    }

    #[test]
    fn test_ssh_scan_rejects_oversized_config_before_read() {
        let f = tempfile::NamedTempFile::new().expect("create temp file");
        f.as_file()
            .set_len(MAX_SSH_CONFIG_BYTES + 1)
            .expect("resize temp file");

        let err = SshScanner::scan(f.path()).expect_err("oversized SSH config should fail");

        assert!(err.to_string().contains("SSH config"));
        assert!(err.to_string().contains("too large"));
    }

    #[test]
    fn test_ssh_scan_rejects_non_utf8_config() {
        let mut f = tempfile::NamedTempFile::new().expect("create temp file");
        f.write_all(&[0xff]).expect("write invalid UTF-8");

        assert!(SshScanner::scan(f.path()).is_err());
    }

    #[test]
    fn test_ssh_ed25519_hostkey_is_quantum_vulnerable() {
        // PQC kex but a classical Ed25519 host key: the host key must still be
        // counted vulnerable (Shor breaks Ed25519), so the config is not 100/100.
        let result = scan_config(
            "KexAlgorithms mlkem768nistp256-sha256@openssh.com\nHostKeyAlgorithms ssh-ed25519",
        );
        assert!(
            result
                .quantum_vulnerable
                .iter()
                .any(|a| a.contains("ed25519")),
            "ssh-ed25519 host key must be flagged quantum-vulnerable: {:?}",
            result.quantum_vulnerable
        );
        assert_ne!(
            result.score, 100,
            "config with a classical host key is not fully PQC-ready"
        );
    }

    #[test]
    fn test_ssh_fully_pqc_config_scores_100_and_skips_comments() {
        let result = scan_config(
            "\n# managed by automation\nKexAlgorithms mlkem768nistp256-sha256@openssh.com\nHostKeyAlgorithms ssh-mldsa\n",
        );

        assert_eq!(result.score, 100);
        assert!(result.quantum_vulnerable.is_empty());
        assert_eq!(result.pqc_safe.len(), 2);
        assert!(result.recommendations.is_empty());
    }

    #[test]
    fn test_ssh_classical_config_recommends_real_openssh_kex_names() {
        // sshd rejects unknown KexAlgorithms names ("Bad SSH2 KexAlgorithms"), so
        // the advice must only name algorithms OpenSSH actually implements.
        let result = scan_config("KexAlgorithms curve25519-sha256\n");

        assert_eq!(result.score, 0);
        assert_eq!(
            result.recommendations,
            vec![
                "Add mlkem768x25519-sha256 (OpenSSH 9.9+) or sntrup761x25519-sha512@openssh.com (OpenSSH 8.5+) to KexAlgorithms."
                    .to_string()
            ]
        );
        assert!(!result.recommendations[0].contains("nistp256-sha256@openssh.com"));
    }

    #[test]
    fn test_pqc_kex_detection() {
        assert!(is_ssh_pqc_kex("mlkem768nistp256-sha256@openssh.com"));
        assert!(is_ssh_pqc_kex("sntrup761x25519-sha512@openssh.com"));
        assert!(is_ssh_pqc_kex("x25519-kyber768-draft00@amazon.com"));
        assert!(!is_ssh_pqc_kex("curve25519-sha256"));
        assert!(!is_ssh_pqc_kex("notkyber-kex"));
        assert!(!is_ssh_pqc_hostkey("ssh-falconer"));
    }

    #[test]
    fn test_ssh_mixed_config_generates_removal_recommendation() {
        let result = scan_config(
            "KexAlgorithms mlkem768nistp256-sha256@openssh.com,curve25519-sha256,ecdh-sha2-nistp256",
        );
        assert_eq!(result.score, 50, "mixed config must score 50");
        assert!(
            !result.pqc_safe.is_empty() && !result.quantum_vulnerable.is_empty(),
            "mixed config should populate both safe and vulnerable lists"
        );
        assert!(
            result
                .recommendations
                .iter()
                .any(|r| r.contains("Remove") && r.contains("curve25519-sha256")),
            "mixed config must emit an actionable removal recommendation; got {:?}",
            result.recommendations
        );
    }

    #[test]
    fn test_ssh_missing_kex_line_assumes_the_openssh_default() {
        let result = scan_config("Port 22\nHostKeyAlgorithms ssh-ed25519\n");

        assert_eq!(
            result.score, 50,
            "default kex is PQ-first but keeps classical"
        );
        assert_eq!(
            result.pqc_safe,
            [
                "mlkem768x25519-sha256",
                "sntrup761x25519-sha512",
                "sntrup761x25519-sha512@openssh.com"
            ]
        );
        assert!(
            result
                .quantum_vulnerable
                .contains(&"ssh-ed25519".to_string())
        );
        assert!(
            result
                .quantum_vulnerable
                .contains(&"curve25519-sha256".to_string())
        );
        assert_eq!(result.recommendations[0], DEFAULT_KEX_ASSUMPTION);
        assert!(
            !result.recommendations.iter().any(|r| r.starts_with("Add ")),
            "the default already has PQ kex; got {:?}",
            result.recommendations
        );

        let explicit = scan_config("KexAlgorithms curve25519-sha256\n");
        assert!(
            !explicit
                .recommendations
                .contains(&DEFAULT_KEX_ASSUMPTION.to_string())
        );
    }

    #[test]
    fn test_ssh_ignores_directives_that_only_share_a_prefix() {
        let result = scan_config(
            "KexAlgorithms mlkem768x25519-sha256\nKexAlgorithmsExtra curve25519-sha256\nHostKeyAlgorithmsExtra ssh-rsa",
        );

        assert!(
            result.quantum_vulnerable.is_empty(),
            "unknown directives must not be parsed as real SSH crypto directives; got {:?}",
            result.quantum_vulnerable
        );
        assert_eq!(result.pqc_safe, ["mlkem768x25519-sha256"]);
    }

    #[test]
    fn test_ssh_removal_modifiers_do_not_count_as_enabled_algorithms() {
        let result =
            scan_config("KexAlgorithms -diffie-hellman-group14-sha1\nHostKeyAlgorithms -ssh-rsa");

        assert!(
            result.quantum_vulnerable.is_empty(),
            "removed algorithms must not be counted as enabled vulnerabilities; got {:?}",
            result.quantum_vulnerable
        );
    }
}
