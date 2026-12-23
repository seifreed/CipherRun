use crate::api::models::response::HealthResponse;

pub fn present_health_response(
    status: String,
    version: String,
    uptime_seconds: u64,
    database: Option<String>,
    queue: Option<String>,
) -> HealthResponse {
    HealthResponse {
        status,
        version,
        uptime_seconds,
        database,
        queue,
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_healthy_response() {
        let response = present_health_response(
            "healthy".to_string(),
            "1.0.0".to_string(),
            42,
            Some("connected".to_string()),
            Some("connected".to_string()),
        );
        assert_eq!(response.status, "healthy");
        assert_eq!(response.version, "1.0.0");
        assert_eq!(response.database.as_deref(), Some("connected"));
        assert_eq!(response.queue.as_deref(), Some("connected"));
    }
}
