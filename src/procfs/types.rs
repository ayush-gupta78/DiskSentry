use serde::{Serialize, Serializer};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize)]
pub struct DescriptorReference {
    pub pid: u32,
    pub process_name: String,
    pub fd: u32,
    #[serde(serialize_with = "serialize_optional_path")]
    pub last_known_path: Option<PathBuf>,
}

fn serialize_optional_path<S: Serializer>(
    path: &Option<PathBuf>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    path.as_ref()
        .map(|path| path.to_string_lossy())
        .serialize(serializer)
}

#[derive(Debug, Serialize)]
pub struct DeletedFile {
    pub device_id: u64,
    pub inode: u64,
    pub link_count: u64,
    pub apparent_bytes: u64,
    pub allocated_bytes: u64,
    pub references: Vec<DescriptorReference>,
}

#[derive(Debug, Serialize)]
pub struct DeletedReport {
    pub unique_file_count: usize,
    pub descriptor_reference_count: usize,
    pub process_count: usize,
    pub total_apparent_bytes: u64,
    pub total_allocated_bytes: u64,
    pub skipped_process_count: u64,
    pub raced_process_count: u64,
    pub skipped_descriptor_count: u64,
    pub raced_descriptor_count: u64,
    pub errors: Vec<String>,
    pub files: Vec<DeletedFile>,
}

impl DeletedReport {
    pub(super) fn empty() -> Self {
        Self {
            unique_file_count: 0,
            descriptor_reference_count: 0,
            process_count: 0,
            total_apparent_bytes: 0,
            total_allocated_bytes: 0,
            skipped_process_count: 0,
            raced_process_count: 0,
            skipped_descriptor_count: 0,
            raced_descriptor_count: 0,
            errors: Vec::new(),
            files: Vec::new(),
        }
    }
}
