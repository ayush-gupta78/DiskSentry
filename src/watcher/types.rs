use serde::{Serialize, Serializer};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Coverage {
    Initializing,
    Active,
    Degraded,
    Recovering,
    Stopped,
}

fn optional_path<S: Serializer>(path: &Option<PathBuf>, serializer: S) -> Result<S::Ok, S::Error> {
    use serde::Serialize;
    path.as_ref()
        .map(|p| p.to_string_lossy())
        .serialize(serializer)
}

/// Each value is emitted as one JSONL record. `None` serializes as `null`.
/// Paths remain raw PathBuf internally; JSON uses the existing lossy policy.
#[derive(Debug, Clone, Serialize)]
pub struct Record {
    #[serde(rename = "type")]
    pub kind: String,
    pub timestamp: String,
    #[serde(serialize_with = "optional_path")]
    pub path: Option<PathBuf>,
    #[serde(serialize_with = "optional_path")]
    pub old_path: Option<PathBuf>,
    pub is_dir: Option<bool>,
    pub device_id: Option<u64>,
    pub inode: Option<u64>,
    pub previous_allocated_bytes: Option<u64>,
    pub current_allocated_bytes: Option<u64>,
    pub allocated_growth_bytes: Option<i128>,
    pub apparent_growth_bytes: Option<i128>,
    pub elapsed_ms: Option<u64>,
    pub average_rate_bytes_per_hour: Option<f64>,
    pub cookie: Option<u32>,
    pub coverage: Coverage,
    pub coverage_complete: bool,
    pub watch_count: usize,
    pub message: Option<String>,
}

impl Record {
    pub(crate) fn new(kind: &str, coverage: Coverage, complete: bool, watch_count: usize) -> Self {
        let timestamp = time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_else(|_| "UTC timestamp unavailable".into());
        Self {
            kind: kind.into(),
            timestamp,
            path: None,
            old_path: None,
            is_dir: None,
            device_id: None,
            inode: None,
            previous_allocated_bytes: None,
            current_allocated_bytes: None,
            allocated_growth_bytes: None,
            apparent_growth_bytes: None,
            elapsed_ms: None,
            average_rate_bytes_per_hour: None,
            cookie: None,
            coverage,
            coverage_complete: complete,
            watch_count,
            message: None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct WatchOptions {
    pub recursive: bool,
    pub one_file_system: bool,
    pub min_growth: u64,
    pub logs_only: bool,
    pub debounce_ms: u64,
    pub duration_secs: Option<u64>,
}

impl Default for WatchOptions {
    fn default() -> Self {
        Self {
            recursive: true,
            one_file_system: false,
            min_growth: 10 * 1024 * 1024,
            logs_only: false,
            debounce_ms: 500,
            duration_secs: None,
        }
    }
}
