use serde::{Serialize, Serializer};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize)]
pub struct EntrySize {
    #[serde(serialize_with = "serialize_path")]
    pub path: PathBuf,
    pub apparent_bytes: u64,
    pub allocated_bytes: u64,
}

impl EntrySize {
    pub fn selected_bytes(&self, apparent: bool) -> u64 {
        if apparent {
            self.apparent_bytes
        } else {
            self.allocated_bytes
        }
    }

    pub(crate) fn add(&mut self, other: &Self) {
        self.apparent_bytes = self.apparent_bytes.saturating_add(other.apparent_bytes);
        self.allocated_bytes = self.allocated_bytes.saturating_add(other.allocated_bytes);
    }
}

#[derive(Debug, Serialize)]
pub struct ScanReport {
    #[serde(serialize_with = "serialize_path")]
    pub root: PathBuf,
    pub apparent_bytes: u64,
    pub allocated_bytes: u64,
    pub file_count: u64,
    pub directory_count: u64,
    pub errors: Vec<String>,
    pub files: Vec<EntrySize>,
    pub directories: Vec<EntrySize>,
}

fn serialize_path<P: AsRef<std::path::Path>, S: Serializer>(
    path: &P,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&path.as_ref().to_string_lossy())
}

impl ScanReport {
    pub(crate) fn new(root: PathBuf) -> Self {
        Self {
            root,
            apparent_bytes: 0,
            allocated_bytes: 0,
            file_count: 0,
            directory_count: 0,
            errors: Vec::new(),
            files: Vec::new(),
            directories: Vec::new(),
        }
    }

    pub(crate) fn add_file(&mut self, file: EntrySize) {
        self.apparent_bytes = self.apparent_bytes.saturating_add(file.apparent_bytes);
        self.allocated_bytes = self.allocated_bytes.saturating_add(file.allocated_bytes);
        self.files.push(file);
    }
}
