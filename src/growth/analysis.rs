use crate::history::{DirectoryRecord, FileRecord, SnapshotData};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::PathBuf;

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    Growing,
    Shrinking,
    Unchanged,
    New,
    Missing,
    Replaced,
    Renamed,
    AttributionChanged,
    UncertainChange,
    UncertainNew,
    UncertainMissing,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileChange {
    #[serde(serialize_with = "crate::history::models::serialize_path")]
    pub path: PathBuf,
    #[serde(serialize_with = "serialize_optional_path")]
    pub previous_path: Option<PathBuf>,
    pub kind: ChangeKind,
    pub previous_device_id: Option<i64>,
    pub previous_inode: Option<i64>,
    pub device_id: Option<i64>,
    pub inode: Option<i64>,
    pub previous_allocated_bytes: Option<i64>,
    pub current_allocated_bytes: Option<i64>,
    pub previous_apparent_bytes: Option<i64>,
    pub current_apparent_bytes: Option<i64>,
    pub allocated_growth_bytes: Option<i128>,
    pub apparent_growth_bytes: Option<i128>,
    // Signed average rate; absent without matched historical evidence.
    pub growth_rate_bytes_per_hour: Option<f64>,
    pub is_log_candidate: bool,
}

fn serialize_optional_path<S: serde::Serializer>(
    path: &Option<PathBuf>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    use serde::Serialize;
    path.as_ref()
        .map(|p| p.to_string_lossy())
        .serialize(serializer)
}

#[derive(Debug, Clone, Serialize)]
pub struct DirectoryChange {
    #[serde(serialize_with = "crate::history::models::serialize_path")]
    pub path: PathBuf,
    pub kind: ChangeKind,
    pub previous_allocated_bytes: Option<i64>,
    pub current_allocated_bytes: Option<i64>,
    pub allocated_growth_bytes: Option<i128>,
    pub apparent_growth_bytes: Option<i128>,
    pub growth_rate_bytes_per_hour: Option<f64>,
}

#[derive(Debug, Serialize)]
pub struct GrowthReport {
    #[serde(serialize_with = "crate::history::models::serialize_path")]
    pub root: PathBuf,
    pub from_id: i64,
    pub to_id: i64,
    pub from_timestamp_utc: String,
    pub to_timestamp_utc: String,
    pub elapsed_ms: i64,
    pub from_complete: bool,
    pub to_complete: bool,
    pub previous_allocated_bytes: i64,
    pub current_allocated_bytes: i64,
    pub total_allocated_change_bytes: i128,
    pub total_apparent_change_bytes: i128,
    pub average_rate_bytes_per_hour: f64,
    pub warnings: Vec<String>,
    pub from_errors: Vec<String>,
    pub to_errors: Vec<String>,
    pub files: Vec<FileChange>,
    pub directories: Vec<DirectoryChange>,
    pub rapid_logs: Vec<FileChange>,
}

fn rate(change: i128, elapsed_ms: i64) -> f64 {
    change as f64 * 3_600_000.0 / elapsed_ms as f64
}

fn kind(delta: i128) -> ChangeKind {
    if delta > 0 {
        ChangeKind::Growing
    } else if delta < 0 {
        ChangeKind::Shrinking
    } else {
        ChangeKind::Unchanged
    }
}

fn file_change(
    root: &std::path::Path,
    prev: Option<&FileRecord>,
    now: Option<&FileRecord>,
    classification: ChangeKind,
    elapsed: i64,
    reliable: bool,
) -> FileChange {
    let relative = now.map_or_else(
        || &prev.expect("one side exists").relative_path,
        |now| &now.relative_path,
    );
    let delta = if reliable {
        Some(
            i128::from(now.map_or(0, |f| f.allocated_bytes))
                - i128::from(prev.map_or(0, |f| f.allocated_bytes)),
        )
    } else {
        None
    };
    let apparent = if reliable {
        Some(
            i128::from(now.map_or(0, |f| f.apparent_bytes))
                - i128::from(prev.map_or(0, |f| f.apparent_bytes)),
        )
    } else {
        None
    };
    FileChange {
        path: root.join(relative),
        previous_path: prev
            .filter(|p| p.relative_path != *relative)
            .map(|p| root.join(&p.relative_path)),
        kind: classification,
        previous_device_id: prev.map(|f| f.device_id),
        previous_inode: prev.map(|f| f.inode),
        device_id: now.map(|f| f.device_id),
        inode: now.map(|f| f.inode),
        previous_allocated_bytes: prev.map(|f| f.allocated_bytes),
        current_allocated_bytes: now.map(|f| f.allocated_bytes),
        previous_apparent_bytes: prev.map(|f| f.apparent_bytes),
        current_apparent_bytes: now.map(|f| f.apparent_bytes),
        allocated_growth_bytes: delta,
        apparent_growth_bytes: apparent,
        growth_rate_bytes_per_hour: if prev.is_some()
            && now.is_some()
            && matches!(
                classification,
                ChangeKind::Growing
                    | ChangeKind::Shrinking
                    | ChangeKind::Unchanged
                    | ChangeKind::Renamed
                    | ChangeKind::AttributionChanged
            ) {
            delta.map(|d| rate(d, elapsed))
        } else {
            None
        },
        is_log_candidate: now.or(prev).is_some_and(|f| f.is_log_candidate),
    }
}

fn directory_change(
    root: &std::path::Path,
    prev: Option<&DirectoryRecord>,
    now: Option<&DirectoryRecord>,
    elapsed: i64,
    reliable: bool,
) -> DirectoryChange {
    let relative = now.map_or_else(
        || &prev.expect("one side exists").relative_path,
        |n| &n.relative_path,
    );
    let delta = reliable.then(|| {
        i128::from(now.map_or(0, |d| d.allocated_bytes))
            - i128::from(prev.map_or(0, |d| d.allocated_bytes))
    });
    DirectoryChange {
        path: root.join(relative),
        kind: match (prev, now) {
            (Some(_), Some(_)) if !reliable => ChangeKind::UncertainChange,
            (Some(_), Some(_)) => kind(delta.unwrap_or(0)),
            (None, Some(_)) if !reliable => ChangeKind::UncertainNew,
            (None, Some(_)) => ChangeKind::New,
            (Some(_), None) if !reliable => ChangeKind::UncertainMissing,
            _ => ChangeKind::Missing,
        },
        previous_allocated_bytes: prev.map(|d| d.allocated_bytes),
        current_allocated_bytes: now.map(|d| d.allocated_bytes),
        allocated_growth_bytes: delta,
        apparent_growth_bytes: reliable.then(|| {
            i128::from(now.map_or(0, |d| d.apparent_bytes))
                - i128::from(prev.map_or(0, |d| d.apparent_bytes))
        }),
        growth_rate_bytes_per_hour: if prev.is_some() && now.is_some() {
            delta.map(|d| rate(d, elapsed))
        } else {
            None
        },
    }
}

pub fn compare(prev: &SnapshotData, now: &SnapshotData) -> io::Result<GrowthReport> {
    if prev.snapshot.root != now.snapshot.root
        || prev.snapshot.one_file_system != now.snapshot.one_file_system
    {
        return Err(invalid("snapshots must share root and scan configuration"));
    }
    if prev.snapshot.id >= now.snapshot.id {
        return Err(invalid("snapshots must be ordered by ID"));
    }
    let elapsed = now
        .snapshot
        .timestamp_ms
        .checked_sub(prev.snapshot.timestamp_ms)
        .filter(|&ms| ms > 0)
        .ok_or_else(|| invalid("snapshot interval must be positive; take a later snapshot"))?;
    let root = &now.snapshot.root;
    let previous_by_id: BTreeMap<_, _> = prev
        .files
        .iter()
        .map(|f| ((f.device_id, f.inode), f))
        .collect();
    let previous_by_path: BTreeMap<_, _> =
        prev.files.iter().map(|f| (&f.relative_path, f)).collect();
    let current_by_path: BTreeSet<_> = now.files.iter().map(|f| &f.relative_path).collect();
    let current_by_id: BTreeSet<_> = now.files.iter().map(|f| (f.device_id, f.inode)).collect();
    let mut matched = BTreeSet::new();
    let mut files = Vec::new();
    for current in &now.files {
        let identity = (current.device_id, current.inode);
        if let Some(previous) = previous_by_id.get(&identity) {
            matched.insert(identity);
            let delta = i128::from(current.allocated_bytes) - i128::from(previous.allocated_bytes);
            let classification = if current.relative_path != previous.relative_path {
                if previous.link_count > 1 || current.link_count > 1 {
                    ChangeKind::AttributionChanged
                } else {
                    ChangeKind::Renamed
                }
            } else {
                kind(delta)
            };
            files.push(file_change(
                root,
                Some(previous),
                Some(current),
                classification,
                elapsed,
                true,
            ));
        } else if let Some(previous) = previous_by_path.get(&current.relative_path) {
            // The previous inode may have moved to another current path. In
            // that case its bytes are already attributed there; a newly
            // occupied old pathname has no independent replacement delta.
            let independent = !current_by_id.contains(&(previous.device_id, previous.inode));
            files.push(file_change(
                root,
                Some(previous),
                Some(current),
                ChangeKind::Replaced,
                elapsed,
                independent && prev.snapshot.complete && now.snapshot.complete,
            ));
        } else {
            files.push(file_change(
                root,
                None,
                Some(current),
                if prev.snapshot.complete {
                    ChangeKind::New
                } else {
                    ChangeKind::UncertainNew
                },
                elapsed,
                prev.snapshot.complete,
            ));
        }
    }
    for previous in &prev.files {
        if !matched.contains(&(previous.device_id, previous.inode))
            && !current_by_path.contains(&previous.relative_path)
        {
            files.push(file_change(
                root,
                Some(previous),
                None,
                if now.snapshot.complete {
                    ChangeKind::Missing
                } else {
                    ChangeKind::UncertainMissing
                },
                elapsed,
                now.snapshot.complete,
            ));
        }
    }
    let old_dirs: BTreeMap<_, _> = prev
        .directories
        .iter()
        .map(|d| (&d.relative_path, d))
        .collect();
    let new_dirs: BTreeMap<_, _> = now
        .directories
        .iter()
        .map(|d| (&d.relative_path, d))
        .collect();
    let mut directories = Vec::new();
    for (path, current) in &new_dirs {
        let previous = old_dirs.get(path).copied();
        directories.push(directory_change(
            root,
            previous,
            Some(current),
            elapsed,
            if previous.is_some() {
                prev.snapshot.complete && now.snapshot.complete
            } else {
                prev.snapshot.complete
            },
        ));
    }
    for (path, previous) in &old_dirs {
        if !new_dirs.contains_key(path) {
            directories.push(directory_change(
                root,
                Some(previous),
                None,
                elapsed,
                now.snapshot.complete,
            ));
        }
    }
    files.sort_unstable_by(|a, b| {
        b.allocated_growth_bytes
            .cmp(&a.allocated_growth_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });
    directories.sort_unstable_by(|a, b| {
        b.allocated_growth_bytes
            .cmp(&a.allocated_growth_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });
    let total_allocated_change_bytes = i128::from(now.snapshot.total_allocated_bytes)
        - i128::from(prev.snapshot.total_allocated_bytes);
    let mut warnings = Vec::new();
    if !prev.snapshot.complete || !now.snapshot.complete {
        warnings.push("One or both scans are incomplete: totals reflect observed entries only; absent files and apparent reductions are not evidence of cleanup.".into());
    }
    Ok(GrowthReport {
        root: root.clone(),
        from_id: prev.snapshot.id,
        to_id: now.snapshot.id,
        from_timestamp_utc: prev.snapshot.timestamp_utc.clone(),
        to_timestamp_utc: now.snapshot.timestamp_utc.clone(),
        elapsed_ms: elapsed,
        from_complete: prev.snapshot.complete,
        to_complete: now.snapshot.complete,
        previous_allocated_bytes: prev.snapshot.total_allocated_bytes,
        current_allocated_bytes: now.snapshot.total_allocated_bytes,
        total_allocated_change_bytes,
        total_apparent_change_bytes: i128::from(now.snapshot.total_apparent_bytes)
            - i128::from(prev.snapshot.total_apparent_bytes),
        average_rate_bytes_per_hour: rate(total_allocated_change_bytes, elapsed),
        warnings,
        from_errors: prev.snapshot.errors.clone(),
        to_errors: now.snapshot.errors.clone(),
        files,
        directories,
        rapid_logs: Vec::new(),
    })
}

impl GrowthReport {
    pub fn select(&mut self, top: usize, min_growth: u64, logs_only: bool, min_rate: f64) {
        self.rapid_logs = self
            .files
            .iter()
            .filter(|f| {
                f.is_log_candidate
                    && matches!(
                        f.kind,
                        ChangeKind::Growing | ChangeKind::Renamed | ChangeKind::AttributionChanged
                    )
                    && f.allocated_growth_bytes
                        .is_some_and(|delta| delta > 0 && delta >= i128::from(min_growth))
                    && f.growth_rate_bytes_per_hour
                        .is_some_and(|rate| rate >= min_rate)
            })
            .take(top)
            .cloned()
            .collect();
        if logs_only {
            self.files.clear();
            self.directories.clear();
        } else {
            self.files.retain(|f| {
                f.allocated_growth_bytes
                    .is_some_and(|d| d.unsigned_abs() >= u128::from(min_growth))
                    || (min_growth == 0 && f.allocated_growth_bytes.is_none())
            });
            self.directories.retain(|d| {
                d.allocated_growth_bytes
                    .is_some_and(|d| d.unsigned_abs() >= u128::from(min_growth))
                    || (min_growth == 0 && d.allocated_growth_bytes.is_none())
            });
            self.files.truncate(top);
            self.directories.truncate(top);
        }
    }
}
