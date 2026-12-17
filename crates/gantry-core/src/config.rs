use serde::{Deserialize, Serialize};

/// Runtime configuration for `GantryEngine`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineConfig {
    /// Minimum submission `max_score` that automatically generates an `Alert`
    /// (in addition to explicit `params.generate_alert = true`).
    pub alert_threshold: i32,
    /// Default retention period in days for newly created alerts.
    pub alert_ttl_days: u32,
    /// Default retention period in days for submissions when `params.ttl` is unspecified.
    pub default_submission_ttl_days: u32,
    /// Maximum accepted single-file upload size in bytes unless `params.ignore_size = true`.
    pub max_file_size: u64,
    /// Maximum number of submissions executing concurrently inside the dispatcher.
    pub max_concurrent_submissions: usize,
    /// Maximum number of services executing concurrently for a single file stage.
    pub max_concurrent_services_per_file: usize,
    /// Interval in seconds between periodic expiry/housekeeping sweeps.
    pub housekeeping_interval_secs: u64,
    /// Interval in seconds between live system heartbeat broadcasts.
    pub heartbeat_interval_secs: u64,
    /// Fallback maximum extraction depth if a submission specifies 0.
    pub default_max_extraction_depth: u32,
    /// Fallback maximum extracted files per submission if a submission specifies 0.
    pub default_max_extracted: u32,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            alert_threshold: 500,
            alert_ttl_days: 90,
            default_submission_ttl_days: 30,
            max_file_size: 100 * 1024 * 1024, // 100 MiB
            max_concurrent_submissions: 16,
            max_concurrent_services_per_file: 8,
            housekeeping_interval_secs: 60,
            heartbeat_interval_secs: 5,
            default_max_extraction_depth: 5,
            default_max_extracted: 100,
        }
    }
}
