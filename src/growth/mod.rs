mod analysis;
mod logs;

pub use analysis::{ChangeKind, DirectoryChange, FileChange, GrowthReport, compare};
pub use logs::is_log_candidate;
