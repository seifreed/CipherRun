use super::ValidationError;
use std::path::{Path, PathBuf};

/// Sanitize and validate filesystem path
///
/// # Security Requirements
/// - Prevents path traversal attacks (CWE-22)
/// - Canonicalizes path and verifies it's within allowed directory
/// - Rejects null bytes and other dangerous characters
/// - OWASP A01:2021 - Broken Access Control
pub fn sanitize_path(path: &str, base_dir: &Path) -> std::result::Result<PathBuf, ValidationError> {
    if path.contains('\0') {
        return Err(ValidationError::InvalidPath(
            "Path contains null byte".to_string(),
        ));
    }

    if path.starts_with('/') || path.starts_with('\\') {
        return Err(ValidationError::InvalidPath(
            "Absolute paths are not allowed".to_string(),
        ));
    }

    if path.contains("..") {
        return Err(ValidationError::InvalidPath(
            "Path traversal sequences (..) are not allowed".to_string(),
        ));
    }

    #[cfg(windows)]
    {
        if path.len() >= 2 && path.as_bytes()[1] == b':' {
            return Err(ValidationError::InvalidPath(
                "Drive letters are not allowed".to_string(),
            ));
        }
    }

    // A bare file name such as `policy.yaml` has an empty parent directory,
    // which names the current directory.
    let base_dir = if base_dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        base_dir
    };
    let full_path = base_dir.join(path);

    let canonical_base = base_dir.canonicalize().map_err(|e| {
        ValidationError::InvalidPath(format!("Cannot canonicalize base dir: {}", e))
    })?;

    let canonical_path = match full_path.canonicalize() {
        Ok(path) => path,
        Err(path_error) => {
            let parent = full_path
                .parent()
                .expect("a non-canonical relative path always has a parent");
            let filename = full_path
                .file_name()
                .expect("a non-canonical relative path always has a filename");
            let canonical_parent = parent.canonicalize().map_err(|parent_error| {
                ValidationError::InvalidPath(format!(
                    "Cannot canonicalize path: {}; parent error: {}",
                    path_error, parent_error
                ))
            })?;
            canonical_parent.join(filename)
        }
    };

    if !canonical_path.starts_with(&canonical_base) {
        return Err(ValidationError::InvalidPath(format!(
            "Path escapes base directory: {} not under {}",
            canonical_path.display(),
            canonical_base.display()
        )));
    }

    Ok(canonical_path)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn test_sanitize_path() {
        let temp_dir = TempDir::new().expect("test assertion should succeed");
        let base = temp_dir.path();

        let test_file = base.join("test.txt");
        fs::write(&test_file, "test").expect("test assertion should succeed");

        let subdir = base.join("subdir");
        fs::create_dir(&subdir).expect("test assertion should succeed");
        let nested_file = subdir.join("test.txt");
        fs::write(&nested_file, "test").expect("test assertion should succeed");

        assert!(sanitize_path("test.txt", base).is_ok());
        assert!(sanitize_path("subdir/test.txt", base).is_ok());

        assert!(sanitize_path("../etc/passwd", base).is_err());
        assert!(sanitize_path("../../etc/passwd", base).is_err());
        assert!(sanitize_path("./../etc/passwd", base).is_err());

        assert!(sanitize_path("/etc/passwd", base).is_err());
        assert!(sanitize_path("\\etc\\passwd", base).is_err());
        assert!(sanitize_path("test\0.txt", base).is_err());
    }

    #[test]
    fn test_sanitize_path_allows_new_file_within_base() {
        let temp_dir = TempDir::new().expect("test assertion should succeed");
        let base = temp_dir.path();

        let safe_path = sanitize_path("newfile.txt", base).expect("test assertion should succeed");
        assert!(safe_path.file_name().is_some());

        fs::write(&safe_path, "test content").expect("Should be able to write to safe path");
        assert!(safe_path.exists(), "File should have been created");

        let _ = fs::remove_file(&safe_path);
    }

    #[test]
    fn test_sanitize_path_rejects_missing_parent() {
        let temp_dir = TempDir::new().expect("test assertion should succeed");
        let base = temp_dir.path();

        let err = sanitize_path("missing/newfile.txt", base)
            .expect_err("missing parent should not be accepted by lexical fallback");
        assert!(err.to_string().contains("Cannot canonicalize path"));
    }

    #[test]
    fn test_sanitize_path_rejects_unavailable_base_directory() {
        let temp_dir = TempDir::new().expect("test assertion should succeed");
        let missing_base = temp_dir.path().join("missing");

        let err = sanitize_path("file.txt", &missing_base)
            .expect_err("a missing base directory must not be accepted");

        assert!(err.to_string().contains("Cannot canonicalize base dir"));
    }

    #[test]
    fn test_sanitize_path_treats_empty_base_as_current_directory() {
        // `Path::new("policy.yaml").parent()` is "", the current directory.
        let existing = sanitize_path("Cargo.toml", Path::new(""))
            .expect("a file in the current directory must resolve");
        assert_eq!(
            existing,
            Path::new("Cargo.toml")
                .canonicalize()
                .expect("Cargo.toml exists in the test working directory")
        );

        let new_file = sanitize_path("not-yet-created.yaml", Path::new(""))
            .expect("a new file in the current directory must resolve");
        assert_eq!(
            new_file,
            Path::new(".")
                .canonicalize()
                .expect("current directory canonicalizes")
                .join("not-yet-created.yaml")
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_sanitize_path_rejects_symlink_that_escapes_base() {
        use std::os::unix::fs::symlink;

        let base_dir = TempDir::new().expect("test assertion should succeed");
        let outside_dir = TempDir::new().expect("test assertion should succeed");
        let outside_file = outside_dir.path().join("secret.txt");
        fs::write(&outside_file, "secret").expect("test assertion should succeed");
        symlink(&outside_file, base_dir.path().join("linked.txt"))
            .expect("test symlink should be created");

        let err = sanitize_path("linked.txt", base_dir.path())
            .expect_err("a symlink target outside the base must be rejected");

        assert!(err.to_string().contains("Path escapes base directory"));
    }
}
