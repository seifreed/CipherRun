use crate::api::{
    jobs::ScanJob,
    models::response::{ScanResponse, ScanStatus, ScanStatusResponse},
};

pub fn present_queued_scan(job: &ScanJob, target: String) -> ScanResponse {
    ScanResponse {
        scan_id: job.id.clone(),
        status: ScanStatus::Queued,
        target,
        websocket_url: Some(format!("/api/v1/scan/{}/stream", job.id)),
        queued_at: job.queued_at,
        estimated_completion: None,
    }
}

pub fn present_scan_status(job: ScanJob) -> ScanStatusResponse {
    // Count down to the estimated completion instead of repeating the
    // remaining time measured at the last progress update.
    let eta_seconds = job.remaining_seconds(chrono::Utc::now());
    let results_url = matches!(job.status, ScanStatus::Completed)
        .then(|| format!("/api/v1/scan/{}/results", job.id));
    let completeness = job
        .completeness
        .filter(|_| matches!(job.status, ScanStatus::Completed));
    let incomplete = completeness.as_ref().map(|c| c.incomplete);
    let (failed_phases, failed_endpoints) = completeness
        .map(|c| (c.failed_phases, c.failed_endpoints))
        .unwrap_or_default();

    ScanStatusResponse {
        scan_id: job.id,
        status: job.status,
        progress: job.progress,
        current_stage: job.current_stage,
        eta_seconds,
        started_at: job.started_at,
        retry_at: job.retry_at,
        completed_at: job.completed_at,
        error: job.error,
        results_url,
        incomplete,
        failed_phases,
        failed_endpoints,
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::jobs::ScanJob;
    use crate::api::models::request::ScanOptions;

    #[test]
    fn present_queued_scan_includes_websocket_url() {
        let job = ScanJob::new("example.com:443".to_string(), ScanOptions::default(), None);

        let response = present_queued_scan(&job, "example.com:443".to_string());

        assert_eq!(response.scan_id, job.id);
        assert_eq!(response.target, "example.com:443");
        assert_eq!(
            response.websocket_url.as_deref(),
            Some(format!("/api/v1/scan/{}/stream", job.id).as_str())
        );
    }

    /// A completed scan says whether it is incomplete (here: it is not); a
    /// scan that has not completed, or one completed before completeness was
    /// recorded, does not say.
    #[test]
    fn present_scan_status_says_whether_a_completed_scan_is_incomplete() {
        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::default(), None);
        let running = serde_json::to_value(present_scan_status(job.clone())).unwrap();
        assert!(running.get("incomplete").is_none());
        job.mark_completed(crate::scanner::ScanResults::default());
        let completed = serde_json::to_value(present_scan_status(job.clone())).unwrap();
        assert_eq!(completed["incomplete"], serde_json::json!(false));
        assert!(completed.get("failed_phases").is_none());
        assert!(completed.get("failed_endpoints").is_none());
        // A cancellation that raced the completion keeps the record but is
        // not a completed scan.
        job.status = ScanStatus::Cancelled;
        assert!(present_scan_status(job.clone()).incomplete.is_none());
        job.status = ScanStatus::Completed;
        job.completeness = None;
        assert!(present_scan_status(job).incomplete.is_none());
    }

    #[test]
    fn present_scan_status_shows_when_a_waiting_retry_starts() {
        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::default(), None);
        let retry_at = chrono::Utc::now() + chrono::Duration::seconds(10);
        job.mark_started();
        job.schedule_retry("connection refused", retry_at);

        let status = present_scan_status(job);
        assert_eq!(status.status, ScanStatus::Queued);
        assert_eq!(status.retry_at, Some(retry_at));
        assert_eq!(status.error.as_deref(), Some("connection refused"));
        let json = serde_json::to_value(&status).unwrap();
        assert_eq!(json["retry_at"], serde_json::json!(retry_at));
        let queued = present_scan_status(ScanJob::new(
            "example.com:443".to_string(),
            ScanOptions::default(),
            None,
        ));
        assert!(
            serde_json::to_value(&queued)
                .unwrap()
                .get("retry_at")
                .is_none()
        );
    }

    #[test]
    fn present_scan_status_only_includes_results_url_when_completed() {
        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::default(), None);
        job.status = ScanStatus::Running;
        job.progress = 42;
        let running = present_scan_status(job.clone());
        assert!(running.results_url.is_none());
        assert_eq!(running.progress, 42);

        job.status = ScanStatus::Completed;
        let completed = present_scan_status(job.clone());
        assert_eq!(
            completed.results_url.as_deref(),
            Some(format!("/api/v1/scan/{}/results", job.id).as_str())
        );
        assert_eq!(completed.progress, 42);
    }

    #[test]
    fn present_scan_status_counts_the_eta_down_from_the_estimate() {
        let mut job = ScanJob::new("example.com:443".to_string(), ScanOptions::default(), None);
        job.status = ScanStatus::Running;
        // A stale value from the last progress update is not repeated.
        job.eta_seconds = Some(5);
        job.estimated_completion = Some(chrono::Utc::now() + chrono::Duration::seconds(120));
        let eta = present_scan_status(job.clone())
            .eta_seconds
            .expect("a running job with a future estimate has an ETA");
        assert!((118..=120).contains(&eta), "{eta}");

        job.estimated_completion = Some(chrono::Utc::now() - chrono::Duration::seconds(1));
        assert_eq!(present_scan_status(job).eta_seconds, None);
    }
}
