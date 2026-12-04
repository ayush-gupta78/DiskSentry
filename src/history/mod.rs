mod database;
pub(crate) mod models;

pub use database::{HistoryDb, db_exclusions, default_db_path, normalize_root};
pub use models::{DirectoryRecord, FileRecord, Snapshot, SnapshotData};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
