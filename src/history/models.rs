use serde::{Serialize, Serializer};
use std::path::{Path, PathBuf};

pub(crate) fn serialize_path<P: AsRef<Path>, S: Serializer>(
    path: &P,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&path.as_ref().to_string_lossy())
}

#[derive(Debug, Clone, Serialize)]
pub struct Snapshot {
    pub id: i64,
    #[serde(serialize_with = "serialize_path")]
    pub root: PathBuf,
    pub one_file_system: bool,
    pub timestamp_ms: i64,
    pub timestamp_utc: String,
    pub total_allocated_bytes: i64,
    pub total_apparent_bytes: i64,
    pub file_count: i64,
    pub directory_count: i64,
    pub error_count: i64,
    pub complete: bool,
    pub errors: Vec<String>,
    // Set only by history listing; compared with the previous compatible snapshot.
    pub allocated_change_bytes: Option<i128>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileRecord {
    #[serde(serialize_with = "serialize_path")]
    pub relative_path: PathBuf,
    pub device_id: i64,
    pub inode: i64,
    pub link_count: i64,
    pub apparent_bytes: i64,
    pub allocated_bytes: i64,
    pub is_log_candidate: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DirectoryRecord {
    #[serde(serialize_with = "serialize_path")]
    pub relative_path: PathBuf,
    pub apparent_bytes: i64,
    pub allocated_bytes: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotData {
    pub snapshot: Snapshot,
    pub files: Vec<FileRecord>,
    pub directories: Vec<DirectoryRecord>,
}
