use crate::{growth::ChangeKind, procfs::DescriptorReference};
use serde::{Serialize, Serializer};
use std::path::PathBuf;

pub(crate) fn path<P: AsRef<std::path::Path>, S: Serializer>(
    value: &P,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&value.as_ref().to_string_lossy())
}

fn optional_path<S: Serializer>(value: &Option<PathBuf>, serializer: S) -> Result<S::Ok, S::Error> {
    use serde::Serialize;
    value
        .as_ref()
        .map(|p| p.to_string_lossy())
        .serialize(serializer)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CandidateCategory {
    Cache,
    TemporaryFile,
    Archive,
    Backup,
    Log,
    LargeFile,
    LargeDirectory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanupRisk {
    Low,
    Medium,
    High,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Limited,
    Moderate,
    Strong,
}

#[derive(Debug, Clone, Serialize)]
pub struct GrowthEvidence {
    pub from_id: i64,
    pub to_id: i64,
    pub elapsed_ms: i64,
    pub kind: ChangeKind,
    pub allocated_growth_bytes: Option<i128>,
    pub growth_rate_bytes_per_hour: Option<f64>,
    pub current_matches_snapshot: bool,
    pub snapshots_complete: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct CleanupCandidate {
    pub category: CandidateCategory,
    #[serde(serialize_with = "path")]
    pub path: PathBuf,
    pub apparent_bytes: u64,
    pub allocated_bytes: u64,
    pub device_id: Option<u64>,
    pub inode: Option<u64>,
    pub link_count: Option<u64>,
    pub risk: CleanupRisk,
    pub confidence: Confidence,
    pub score: u8,
    pub score_factors: Vec<String>,
    pub reasons: Vec<String>,
    pub manual_actions: Vec<String>,
    pub warnings: Vec<String>,
    pub growth: Option<GrowthEvidence>,
    #[serde(serialize_with = "optional_path")]
    pub overlaps_with: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeletedFinding {
    pub device_id: u64,
    pub inode: u64,
    pub allocated_bytes: u64,
    pub apparent_bytes: u64,
    pub references: Vec<DescriptorReference>,
    pub scope: &'static str,
    pub risk: CleanupRisk,
    pub reasons: Vec<String>,
    pub manual_actions: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct AdvisorReport {
    #[serde(serialize_with = "path")]
    pub root: PathBuf,
    pub allocated_bytes: u64,
    pub apparent_bytes: u64,
    pub file_count: u64,
    pub directory_count: u64,
    pub scan_complete: bool,
    pub scan_errors: Vec<String>,
    pub candidate_count: usize,
    pub candidates: Vec<CleanupCandidate>,
    pub deleted_open_count: usize,
    pub deleted_open: Vec<DeletedFinding>,
    pub procfs_skipped_process_count: u64,
    pub procfs_skipped_descriptor_count: u64,
    pub procfs_raced_process_count: u64,
    pub procfs_raced_descriptor_count: u64,
    pub procfs_errors: Vec<String>,
    pub history_from_id: Option<i64>,
    pub history_to_id: Option<i64>,
    pub warnings: Vec<String>,
}
