use super::types::{CandidateCategory, CleanupRisk, Confidence};
use crate::growth::is_log_candidate;
use std::path::{Component, Path, PathBuf};

/// Lexically normalize absolute paths without dereferencing symlinks. Caller
/// obtains candidate paths from the scanner, which never follows symlinks.
fn normalized(path: &Path) -> PathBuf {
    let mut result = PathBuf::from("/");
    for component in path.components() {
        match component {
            Component::Normal(part) => result.push(part),
            Component::ParentDir => {
                result.pop();
            }
            _ => {}
        }
    }
    result
}

pub fn protected(path: &Path) -> bool {
    let path = normalized(path);
    [
        "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/proc", "/sys", "/dev",
    ]
    .iter()
    .any(|prefix| path.starts_with(prefix))
}

#[derive(Debug, Clone)]
pub struct CacheLocations {
    locations: Vec<PathBuf>,
}

impl CacheLocations {
    pub fn new(home: Option<&Path>, xdg: Option<&Path>) -> Self {
        let mut locations = Vec::new();
        if let Some(home) = home.filter(|home| home.is_absolute()) {
            locations.push(normalized(&home.join(".cache")));
        }
        if let Some(xdg) = xdg.filter(|xdg| xdg.is_absolute()) {
            locations.push(normalized(xdg));
        }
        locations.sort();
        locations.dedup();
        Self { locations }
    }

    pub fn from_environment() -> Self {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        let xdg = std::env::var_os("XDG_CACHE_HOME").map(PathBuf::from);
        Self::new(home.as_deref(), xdg.as_deref())
    }

    pub fn contains(&self, path: &Path) -> bool {
        self.locations
            .iter()
            .any(|base| normalized(path).starts_with(base))
    }

    pub fn is_root(&self, path: &Path) -> bool {
        self.locations.iter().any(|base| normalized(path) == *base)
    }
}

fn sensitive_file(path: &Path) -> bool {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    [".db", ".sqlite", ".sqlite3", ".mdb", ".key", ".pem"]
        .iter()
        .any(|ext| name.ends_with(ext))
}

fn temp_name(path: &Path) -> bool {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    name.ends_with(".tmp")
        || name.ends_with(".temp")
        || name.ends_with(".swp")
        || name.starts_with("tmp-")
}

pub fn classify_file(
    path: &Path,
    caches: &CacheLocations,
) -> (CandidateCategory, CleanupRisk, Confidence) {
    let under_cache = caches.contains(path);
    let temp_location = ["/tmp", "/var/tmp"]
        .iter()
        .any(|base| normalized(path).starts_with(base));
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let category = if is_log_candidate(path) {
        CandidateCategory::Log
    } else if sensitive_file(path) || protected(path) {
        CandidateCategory::LargeFile
    } else if under_cache {
        CandidateCategory::Cache
    } else if temp_name(path) {
        CandidateCategory::TemporaryFile
    } else if name.ends_with(".bak") || name.ends_with(".backup") {
        CandidateCategory::Backup
    } else if [".zip", ".tar", ".tar.gz", ".tgz", ".7z", ".iso", ".img"]
        .iter()
        .any(|ext| name.ends_with(ext))
    {
        CandidateCategory::Archive
    } else {
        CandidateCategory::LargeFile
    };
    let risk = if protected(path)
        || sensitive_file(path)
        || matches!(category, CandidateCategory::Log | CandidateCategory::Backup)
    {
        CleanupRisk::High
    } else if under_cache {
        CleanupRisk::Medium
    } else {
        CleanupRisk::Unknown
    };
    let confidence = if (under_cache && !protected(path)) || (temp_location && temp_name(path)) {
        Confidence::Moderate
    } else {
        Confidence::Limited
    };
    (category, risk, confidence)
}

pub(crate) fn classify_directory(
    path: &Path,
    caches: &CacheLocations,
) -> Option<(CandidateCategory, CleanupRisk, Confidence)> {
    if caches.is_root(path) {
        return None;
    } // Never suggest clearing an entire cache tree.
    if caches.contains(path) && !protected(path) {
        return Some((
            CandidateCategory::Cache,
            CleanupRisk::Medium,
            Confidence::Moderate,
        ));
    }
    Some((
        CandidateCategory::LargeDirectory,
        if protected(path) {
            CleanupRisk::High
        } else {
            CleanupRisk::Unknown
        },
        Confidence::Limited,
    ))
}
