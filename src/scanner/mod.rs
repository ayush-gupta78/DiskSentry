mod stats;
mod walker;

pub use stats::{EntrySize, ScanReport};
pub use walker::{FileIdentity, scan, scan_excluding};

#[derive(Debug, Clone, Copy, Default)]
pub struct ScanOptions {
    pub one_file_system: bool,
}
