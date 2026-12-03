// Job Storage - Persistence layer for jobs

use crate::Result;
use crate::api::jobs::ScanJob;
use crate::api::models::response::ScanStatus;
use std::io::Write;
use uuid::Uuid;

const MAX_JOB_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_JOB_FILES: usize = 10_000;

/// Job storage trait for persisting jobs
pub trait JobStorage: Send + Sync {
    /// Save job to storage
    fn save_job(&self, job: &ScanJob) -> Result<()>;

    /// Load job from storage
    fn load_job(&self, id: &str) -> Result<Option<ScanJob>>;

    /// Load all jobs
    fn load_all_jobs(&self) -> Result<Vec<ScanJob>>;

    /// Delete job
    fn delete_job(&self, id: &str) -> Result<()>;
}

/// File-based job storage (simple implementation)
pub struct FileJobStorage {
    base_path: std::path::PathBuf,
}

impl FileJobStorage {
    /// Create new file-based storage
    pub fn new(base_path: impl Into<std::path::PathBuf>) -> Result<Self> {
        let base_path = base_path.into();
        std::fs::create_dir_all(&base_path)?;

        Ok(Self { base_path })
    }

    /// Get path for job file
    fn job_path(&self, id: &str) -> Result<std::path::PathBuf> {
        if id.contains(std::path::MAIN_SEPARATOR) {
            return Err(crate::TlsError::InvalidInput {
                message: format!("Invalid job id: {id}"),
            });
        }
        let uuid = Uuid::parse_str(id).map_err(|_| crate::TlsError::InvalidInput {
            message: format!("Invalid job id: {id}"),
        })?;
        if uuid.to_string() != id {
            return Err(crate::TlsError::InvalidInput {
                message: format!("Invalid job id: {id}"),
            });
        }
        Ok(self.base_path.join(format!("{}.json", id)))
    }

    fn read_job_file(path: &std::path::Path) -> Result<String> {
        let size = std::fs::metadata(path)?.len();
        if size > MAX_JOB_FILE_BYTES {
            return Err(crate::TlsError::InvalidInput {
                message: format!(
                    "Job file {} is too large: {} bytes (max {})",
                    path.display(),
                    size,
                    MAX_JOB_FILE_BYTES
                ),
            });
        }

        Ok(std::fs::read_to_string(path)?)
    }

    fn validate_loaded_job(expected_id: &str, job: &ScanJob) -> Result<()> {
        if job.id != expected_id {
            return Err(crate::TlsError::ParseError {
                message: format!(
                    "Persisted job id mismatch: file is {expected_id}, payload is {}",
                    job.id
                ),
            });
        }
        if job.progress > 100 {
            return Err(crate::TlsError::ParseError {
                message: format!("Persisted job progress is out of range: {}", job.progress),
            });
        }
        if matches!(
            job.status,
            ScanStatus::Completed | ScanStatus::Failed | ScanStatus::Cancelled
        ) && job.completed_at.is_none()
        {
            return Err(crate::TlsError::ParseError {
                message: "Persisted terminal job is missing completed_at".to_string(),
            });
        }
        if matches!(job.status, ScanStatus::Completed) && job.results.is_none() {
            return Err(crate::TlsError::ParseError {
                message: "Persisted completed job is missing results".to_string(),
            });
        }
        if matches!(job.status, ScanStatus::Failed)
            && job.error.as_deref().is_none_or(str::is_empty)
        {
            return Err(crate::TlsError::ParseError {
                message: "Persisted failed job is missing error".to_string(),
            });
        }
        Ok(())
    }

    fn validate_job_file_count(count: usize) -> Result<()> {
        if count > MAX_JOB_FILES {
            return Err(crate::TlsError::InvalidInput {
                message: format!(
                    "Too many persisted job files: {} (max {})",
                    count, MAX_JOB_FILES
                ),
            });
        }

        Ok(())
    }

    fn job_id_from_path(path: &std::path::Path) -> Result<&str> {
        path.file_stem()
            .and_then(|stem| stem.to_str())
            .ok_or_else(|| crate::TlsError::InvalidInput {
                message: format!("Invalid job file name: {}", path.display()),
            })
    }
}

impl JobStorage for FileJobStorage {
    fn save_job(&self, job: &ScanJob) -> Result<()> {
        let path = self.job_path(&job.id)?;
        Self::validate_loaded_job(&job.id, job)?;
        let json = serde_json::to_string_pretty(job)?;
        if json.len() as u64 > MAX_JOB_FILE_BYTES {
            return Err(crate::TlsError::InvalidInput {
                message: format!(
                    "Job {} is too large to persist: {} bytes (max {})",
                    job.id,
                    json.len(),
                    MAX_JOB_FILE_BYTES
                ),
            });
        }
        let mut temporary = tempfile::NamedTempFile::new_in(&self.base_path)?;
        temporary.write_all(json.as_bytes())?;
        temporary.as_file().sync_all()?;
        temporary.persist(&path).map_err(|error| error.error)?;
        Ok(())
    }

    fn load_job(&self, id: &str) -> Result<Option<ScanJob>> {
        let path = self.job_path(id)?;

        if !path.exists() {
            return Ok(None);
        }

        let json = Self::read_job_file(&path)?;
        let job: ScanJob = serde_json::from_str(&json)?;
        Self::validate_loaded_job(id, &job)?;
        Ok(Some(job))
    }

    fn load_all_jobs(&self) -> Result<Vec<ScanJob>> {
        let mut jobs = Vec::new();

        for entry in std::fs::read_dir(&self.base_path)? {
            let entry = entry?;
            let path = entry.path();

            if path.extension().and_then(|s| s.to_str()) == Some("json") {
                Self::validate_job_file_count(jobs.len() + 1)?;
                let expected_id = Self::job_id_from_path(&path)?;
                self.job_path(expected_id)?;
                let json = Self::read_job_file(&path)?;
                let job = serde_json::from_str::<ScanJob>(&json).map_err(|e| {
                    crate::TlsError::ParseError {
                        message: format!("Failed to parse job file {}: {}", path.display(), e),
                    }
                })?;
                Self::validate_loaded_job(expected_id, &job)?;
                jobs.push(job);
            }
        }

        Ok(jobs)
    }

    fn delete_job(&self, id: &str) -> Result<()> {
        let path = self.job_path(id)?;

        if path.exists() {
            std::fs::remove_file(path)?;
        }

        Ok(())
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::models::{request::ScanOptions, response::ScanStatus};
    use std::fs::File;
    use tempfile::TempDir;

    fn temp_storage() -> (TempDir, FileJobStorage) {
        let temp_dir = TempDir::new().expect("test assertion should succeed");
        let storage = FileJobStorage::new(temp_dir.path()).expect("test assertion should succeed");
        (temp_dir, storage)
    }

    fn test_job() -> ScanJob {
        ScanJob::new("example.com:443".to_string(), ScanOptions::default(), None)
    }

    fn write_job(temp_dir: &TempDir, job: &ScanJob) {
        let json = serde_json::to_string(job).expect("test assertion should succeed");
        std::fs::write(temp_dir.path().join(format!("{}.json", job.id)), json)
            .expect("test assertion should succeed");
    }

    #[test]
    fn test_file_storage() {
        let (_temp_dir, storage) = temp_storage();
        let job = test_job();

        // Save
        storage
            .save_job(&job)
            .expect("test assertion should succeed");

        // Load
        let loaded = storage
            .load_job(&job.id)
            .unwrap()
            .expect("test assertion should succeed");
        assert_eq!(loaded.id, job.id);
        assert_eq!(loaded.target, job.target);

        // Delete
        storage
            .delete_job(&job.id)
            .expect("test assertion should succeed");
        assert!(storage.load_job(&job.id).unwrap().is_none());
    }

    #[test]
    fn test_storage_creation_fails_when_base_path_is_a_file() {
        let temp_dir = TempDir::new().expect("test assertion should succeed");
        let path_buf_storage = FileJobStorage::new(temp_dir.path().join("created-from-pathbuf"))
            .expect("a valid PathBuf should create storage");
        assert!(path_buf_storage.base_path.is_dir());

        let path_buf = temp_dir.path().join("created-from-pathbuf-reference");
        let path_buf_reference_storage = FileJobStorage::new(&path_buf)
            .expect("a valid PathBuf reference should create storage");
        assert!(path_buf_reference_storage.base_path.is_dir());

        let file_path = temp_dir.path().join("not-a-directory");
        std::fs::write(&file_path, "occupied").expect("test file should be written");

        assert!(FileJobStorage::new(file_path).is_err());
    }

    #[test]
    fn test_load_all_jobs_loads_valid_jobs_and_ignores_other_files() {
        let (temp_dir, storage) = temp_storage();
        let job = test_job();
        write_job(&temp_dir, &job);
        std::fs::write(temp_dir.path().join("notes.txt"), "not a job")
            .expect("unrelated file should be written");

        let jobs = storage.load_all_jobs().expect("valid jobs should load");

        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].id, job.id);
    }

    #[test]
    fn test_delete_missing_job_is_idempotent() {
        let (_temp_dir, storage) = temp_storage();

        storage
            .delete_job(&Uuid::new_v4().to_string())
            .expect("deleting a missing job should succeed");
    }

    #[test]
    fn test_delete_job_reports_filesystem_errors() {
        let (temp_dir, storage) = temp_storage();
        let job_id = Uuid::new_v4().to_string();
        std::fs::create_dir(temp_dir.path().join(format!("{job_id}.json")))
            .expect("test directory should be created");

        assert!(storage.delete_job(&job_id).is_err());
    }

    #[test]
    fn test_save_job_reports_missing_storage_directory() {
        let (temp_dir, storage) = temp_storage();
        std::fs::remove_dir(temp_dir.path()).expect("empty storage directory should be removed");

        assert!(storage.save_job(&test_job()).is_err());
    }

    #[test]
    fn test_save_job_reports_persist_failure_without_replacing_directory() {
        let (temp_dir, storage) = temp_storage();
        let job = test_job();
        let destination = temp_dir.path().join(format!("{}.json", job.id));
        std::fs::create_dir(&destination).expect("destination directory should be created");

        assert!(storage.save_job(&job).is_err());
        assert!(destination.is_dir());
    }

    #[test]
    fn test_load_all_jobs_reports_corrupt_job_file() {
        let (temp_dir, storage) = temp_storage();
        let job_id = Uuid::new_v4().to_string();
        std::fs::write(temp_dir.path().join(format!("{job_id}.json")), "{not-json")
            .expect("test assertion should succeed");

        let err = storage
            .load_all_jobs()
            .expect_err("corrupt persisted job should fail loudly");

        assert!(err.to_string().contains("Failed to parse job file"));
    }

    #[test]
    fn test_load_job_reports_corrupt_job_file() {
        let (temp_dir, storage) = temp_storage();
        let job_id = Uuid::new_v4().to_string();
        std::fs::write(temp_dir.path().join(format!("{job_id}.json")), "{not-json")
            .expect("test assertion should succeed");

        let err = storage
            .load_job(&job_id)
            .expect_err("corrupt persisted job should fail loudly");

        assert!(matches!(err, crate::TlsError::SerializationError(_)));
    }

    #[test]
    fn test_load_all_jobs_rejects_payload_id_mismatch() {
        let (temp_dir, storage) = temp_storage();
        let mut job = test_job();
        job.id = Uuid::new_v4().to_string();
        let json = serde_json::to_string(&job).expect("test assertion should succeed");
        std::fs::write(
            temp_dir.path().join(format!("{}.json", Uuid::new_v4())),
            json,
        )
        .expect("test assertion should succeed");

        let err = storage
            .load_all_jobs()
            .expect_err("mismatched persisted id should fail");

        assert!(err.to_string().contains("Persisted job id mismatch"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_load_all_jobs_rejects_non_utf8_job_filename() {
        use std::os::unix::ffi::OsStringExt;

        let (temp_dir, storage) = temp_storage();
        let file_name = std::ffi::OsString::from_vec(vec![0xff, b'.', b'j', b's', b'o', b'n']);
        std::fs::write(temp_dir.path().join(file_name), "{}").expect("fixture should be written");

        let err = storage
            .load_all_jobs()
            .expect_err("non-UTF-8 job filename should be rejected");

        assert!(err.to_string().contains("Invalid job file name"));
    }

    #[cfg(unix)]
    #[test]
    fn test_job_id_from_path_rejects_non_utf8_stem() {
        use std::os::unix::ffi::OsStrExt;

        let path = std::path::Path::new(std::ffi::OsStr::from_bytes(&[
            0xff, b'.', b'j', b's', b'o', b'n',
        ]));
        let err = FileJobStorage::job_id_from_path(path)
            .expect_err("non-UTF-8 job filename should be rejected");

        assert!(err.to_string().contains("Invalid job file name"));
    }

    #[test]
    fn test_load_job_rejects_oversized_file_before_read() {
        let (temp_dir, storage) = temp_storage();
        let job_id = Uuid::new_v4().to_string();
        let path = temp_dir.path().join(format!("{job_id}.json"));
        let file = File::create(&path).expect("test assertion should succeed");
        file.set_len(MAX_JOB_FILE_BYTES + 1)
            .expect("test assertion should succeed");

        let err = storage
            .load_job(&job_id)
            .expect_err("oversized persisted job should fail before reading");

        assert!(err.to_string().contains("Job file"));
        assert!(err.to_string().contains("too large"));
    }

    #[test]
    fn test_read_job_file_rejects_non_utf8_data() {
        let temp_dir = TempDir::new().expect("test assertion should succeed");
        let path = temp_dir.path().join("invalid.json");
        std::fs::write(&path, [0xff]).expect("invalid UTF-8 test bytes should be written");

        assert!(FileJobStorage::read_job_file(&path).is_err());
    }

    #[test]
    fn test_read_job_file_reports_missing_file() {
        let temp_dir = TempDir::new().expect("test assertion should succeed");
        let path = temp_dir.path().join("missing.json");

        assert!(FileJobStorage::read_job_file(&path).is_err());
    }

    #[test]
    fn test_load_all_jobs_rejects_oversized_file_before_read() {
        let (temp_dir, storage) = temp_storage();
        let job_id = Uuid::new_v4().to_string();
        let path = temp_dir.path().join(format!("{job_id}.json"));
        let file = File::create(&path).expect("test assertion should succeed");
        file.set_len(MAX_JOB_FILE_BYTES + 1)
            .expect("test assertion should succeed");

        let err = storage
            .load_all_jobs()
            .expect_err("oversized persisted job should fail before reading");

        assert!(err.to_string().contains("Job file"));
        assert!(err.to_string().contains("too large"));
    }

    #[test]
    fn test_validate_job_file_count_rejects_above_limit() {
        assert!(FileJobStorage::validate_job_file_count(MAX_JOB_FILES).is_ok());

        let err = FileJobStorage::validate_job_file_count(MAX_JOB_FILES + 1)
            .expect_err("too many persisted jobs should fail");

        assert!(err.to_string().contains("Too many persisted job files"));
    }

    #[test]
    fn test_save_job_rejects_oversized_serialized_job() {
        let (temp_dir, storage) = temp_storage();
        let mut job = test_job();
        job.status = ScanStatus::Failed;
        job.completed_at = Some(chrono::Utc::now());
        job.error = Some("x".repeat(MAX_JOB_FILE_BYTES as usize));

        let err = storage
            .save_job(&job)
            .expect_err("oversized serialized job should not be written");

        assert!(err.to_string().contains("too large to persist"));
        assert!(!temp_dir.path().join(format!("{}.json", job.id)).exists());
    }

    #[test]
    fn test_load_job_rejects_payload_id_mismatch() {
        let (temp_dir, storage) = temp_storage();
        let mut job = test_job();
        let file_id = job.id.clone();
        job.id = Uuid::new_v4().to_string();

        let json = serde_json::to_string(&job).expect("test assertion should succeed");
        std::fs::write(temp_dir.path().join(format!("{file_id}.json")), json)
            .expect("test assertion should succeed");

        let err = storage
            .load_job(&file_id)
            .expect_err("mismatched persisted id should fail");

        assert!(err.to_string().contains("Persisted job id mismatch"));
    }

    #[test]
    fn test_load_job_rejects_out_of_range_progress() {
        let (temp_dir, storage) = temp_storage();
        let mut job = test_job();
        job.progress = 101;

        write_job(&temp_dir, &job);

        let err = storage
            .load_job(&job.id)
            .expect_err("out-of-range persisted progress should fail");

        assert!(err.to_string().contains("progress is out of range"));
    }

    #[test]
    fn test_load_job_rejects_completed_job_without_results() {
        let (temp_dir, storage) = temp_storage();
        let mut job = test_job();
        job.status = ScanStatus::Completed;
        job.progress = 100;
        job.completed_at = Some(chrono::Utc::now());

        write_job(&temp_dir, &job);

        let err = storage
            .load_job(&job.id)
            .expect_err("completed job without results should fail");

        assert!(err.to_string().contains("missing results"));
    }

    #[test]
    fn test_file_storage_round_trips_completed_job_with_results() {
        let (_temp_dir, storage) = temp_storage();
        let mut job = test_job();
        job.mark_completed(crate::scanner::ScanResults::default());

        storage
            .save_job(&job)
            .expect("completed job with results should be persisted");

        let loaded = storage
            .load_job(&job.id)
            .expect("completed job should load")
            .expect("persisted job should exist");
        assert_eq!(loaded.status, ScanStatus::Completed);
        assert!(loaded.results.is_some());
    }

    #[test]
    fn test_load_job_rejects_failed_job_without_error() {
        let (temp_dir, storage) = temp_storage();
        let mut job = test_job();
        job.status = ScanStatus::Failed;
        job.completed_at = Some(chrono::Utc::now());

        write_job(&temp_dir, &job);

        let err = storage
            .load_job(&job.id)
            .expect_err("failed job without error should fail");

        assert!(err.to_string().contains("missing error"));
    }

    #[test]
    fn test_load_job_rejects_terminal_job_without_completed_at() {
        let (temp_dir, storage) = temp_storage();
        let mut job = test_job();
        job.status = ScanStatus::Cancelled;

        write_job(&temp_dir, &job);

        let err = storage
            .load_job(&job.id)
            .expect_err("terminal job without completed_at should fail");

        assert!(err.to_string().contains("missing completed_at"));
    }

    #[test]
    fn test_save_job_rejects_unloadable_terminal_job() {
        let (temp_dir, storage) = temp_storage();
        let mut job = test_job();
        job.status = ScanStatus::Completed;
        job.progress = 100;
        job.completed_at = Some(chrono::Utc::now());

        let err = storage
            .save_job(&job)
            .expect_err("storage should reject jobs it cannot load back");

        assert!(err.to_string().contains("missing results"));
        assert!(!temp_dir.path().join(format!("{}.json", job.id)).exists());
    }

    #[test]
    fn test_load_all_jobs_rejects_invalid_or_mismatched_file_ids() {
        let (temp_dir, storage) = temp_storage();
        let job = test_job();
        let json = serde_json::to_string(&job).expect("test assertion should succeed");
        std::fs::write(temp_dir.path().join("not-a-job-id.json"), json)
            .expect("test assertion should succeed");

        let err = storage
            .load_all_jobs()
            .expect_err("invalid persisted file id should fail");

        assert!(err.to_string().contains("Invalid job id"));
    }

    #[test]
    fn test_file_storage_rejects_invalid_job_ids() {
        let (temp_dir, storage) = temp_storage();

        let mut job = test_job();
        job.id = "../outside".to_string();

        assert!(storage.save_job(&job).is_err());
        assert!(storage.load_job("../outside").is_err());
        assert!(storage.delete_job("../outside").is_err());
        assert!(
            storage
                .load_job("550E8400-E29B-41D4-A716-446655440000")
                .is_err()
        );
        assert!(!temp_dir.path().join("../outside.json").exists());
    }
}
