use super::{
    classification::{CacheLocations, classify_directory, classify_file, protected},
    scoring::score,
    types::{
        AdvisorReport, CandidateCategory, CleanupCandidate, CleanupRisk, Confidence,
        DeletedFinding, GrowthEvidence,
    },
};
use crate::{
    ScanOptions,
    growth::{GrowthReport, compare},
    history::{HistoryDb, db_exclusions, default_db_path, normalize_root},
    procfs::{self, DeletedReport},
    scanner::{FileIdentity, ScanReport, scan_excluding},
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Debug, Clone)]
pub struct SuggestOptions {
    pub top: usize,
    pub min_size: u64,
    pub one_file_system: bool,
    pub db: Option<PathBuf>,
}

impl Default for SuggestOptions {
    fn default() -> Self {
        Self {
            top: 10,
            min_size: 100_000_000,
            one_file_system: false,
            db: None,
        }
    }
}

fn error(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

/// One filesystem scan, optional read-only history lookup, one /proc scan.
/// No snapshot, database file, or application object is ever written.
pub fn suggest(root: &Path, options: &SuggestOptions) -> Result<AdvisorReport> {
    if options.top == 0 {
        return Err(error("--top must be positive").into());
    }
    let root = normalize_root(root)?;
    let mut warnings = Vec::new();
    let db_location = if let Some(db) = &options.db {
        Some(db.clone())
    } else {
        match default_db_path() {
            Ok(db) => Some(db),
            Err(err) => {
                warnings.push(format!("History location unavailable: {err}"));
                None
            }
        }
    };
    let excluded = match &db_location {
        Some(db) => {
            if fs::symlink_metadata(db).is_ok_and(|m| m.file_type().is_symlink()) {
                return Err(error("history database cannot be a symlink").into());
            }
            if db.is_dir() {
                return Err(error("history database path is a directory").into());
            }
            db_exclusions(db)?
        }
        None => Vec::new(),
    };
    let (scan, identities) = scan_excluding(
        &root,
        ScanOptions {
            one_file_system: options.one_file_system,
        },
        &excluded,
    )?;
    if scan.files.len() != identities.len() {
        return Err(error("scanner identities out of sync").into());
    }
    let history = if let Some(db) = db_location.as_ref().filter(|db| db.is_file()) {
        match HistoryDb::open_readonly(db)
            .and_then(|db| db.latest_pair_for(&root, options.one_file_system))
        {
            Ok(Some((previous, current))) => match compare(&previous, &current) {
                Ok(growth) => Some(growth),
                Err(err) => {
                    warnings.push(format!("Compatible history could not be compared: {err}"));
                    None
                }
            },
            Ok(None) => {
                warnings.push("Fewer than two compatible snapshots; recommendations use current size and location only.".into());
                None
            }
            Err(err) => {
                warnings.push(format!("History unavailable (no changes made): {err}"));
                None
            }
        }
    } else {
        warnings.push(
            "No history database found; recommendations use current size and location only.".into(),
        );
        None
    };
    let processes = match procfs::inspect(None) {
        Ok(processes) => Some(processes),
        Err(err) => {
            warnings.push(format!(
                "Process inspection unavailable: {err}; deleted-open results may be incomplete."
            ));
            None
        }
    };
    let db_inode = db_location
        .as_ref()
        .and_then(|db| fs::metadata(db).ok())
        .map(|m| (m.dev(), m.ino()));
    Ok(suggest_from(
        scan,
        identities,
        history,
        processes,
        CacheLocations::from_environment(),
        options,
        db_inode,
        warnings,
    ))
}

/// Pure recommendation assembly for deterministic tests and external callers.
#[allow(clippy::too_many_arguments)]
pub fn suggest_from(
    scan: ScanReport,
    identities: Vec<FileIdentity>,
    growth: Option<GrowthReport>,
    processes: Option<DeletedReport>,
    caches: CacheLocations,
    options: &SuggestOptions,
    db_inode: Option<(u64, u64)>,
    mut warnings: Vec<String>,
) -> AdvisorReport {
    let root = scan.root.clone();
    let mut by_inode = BTreeMap::new();
    let mut by_directory = BTreeMap::new();
    let (history_from_id, history_to_id) = if let Some(history) = &growth {
        for file in &history.files {
            if let (Some(dev), Some(ino)) = (file.device_id, file.inode) {
                by_inode.insert((dev, ino), file);
            }
        }
        for dir in &history.directories {
            by_directory.insert(dir.path.clone(), dir);
        }
        warnings.extend(history.warnings.iter().cloned());
        (Some(history.from_id), Some(history.to_id))
    } else {
        (None, None)
    };
    if !scan.errors.is_empty() {
        warnings.push(
            "The filesystem scan was incomplete; missing paths and lower totals are uncertain."
                .into(),
        );
    }
    if db_inode.is_some_and(|id| {
        identities
            .iter()
            .any(|entry| (entry.device_id, entry.inode) == id)
    }) {
        warnings.push("Another hard link to DiskSentry's history database is included in scan totals but excluded from recommendations; move the DB outside the scanned root for clean accounting.".into());
    }
    warnings.push("Observed allocated sizes are not guaranteed reclaimable; file and containing-directory sizes overlap and must not be added.".into());
    let mut candidates = Vec::new();
    // App-specific cache directories first. Generic parent directories are
    // suppressed when they overlap another directory investigation target.
    let mut dirs: Vec<_> = scan.directories.iter().collect();
    dirs.sort_unstable_by(|a, b| {
        let priority = |path: &Path| if caches.contains(path) { 0 } else { 1 };
        priority(&a.path)
            .cmp(&priority(&b.path))
            .then_with(|| {
                a.path
                    .components()
                    .count()
                    .cmp(&b.path.components().count())
            })
            .then_with(|| a.path.cmp(&b.path))
    });
    let mut selected_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    for dir in dirs {
        if dir.allocated_bytes == 0 || dir.allocated_bytes < options.min_size {
            continue;
        }
        let Some((category, risk, confidence)) = classify_directory(&dir.path, &caches) else {
            continue;
        };
        if dir
            .path
            .ancestors()
            .any(|ancestor| selected_dirs.contains(ancestor))
            || selected_dirs
                .range(dir.path.clone()..)
                .next()
                .is_some_and(|child| child.starts_with(&dir.path))
        {
            continue;
        }
        let historical = by_directory.get(&dir.path).and_then(|change| {
            growth.as_ref().map(|g| GrowthEvidence {
                from_id: g.from_id,
                to_id: g.to_id,
                elapsed_ms: g.elapsed_ms,
                kind: change.kind,
                allocated_growth_bytes: change.allocated_growth_bytes,
                growth_rate_bytes_per_hour: change.growth_rate_bytes_per_hour,
                // Snapshot schema stores directory paths/totals but not their
                // identity or a verifiable content fingerprint. Equal totals
                // cannot prove this is the same tree; never award a bonus.
                current_matches_snapshot: false,
                snapshots_complete: g.from_complete && g.to_complete,
            })
        });
        let mut candidate = base_candidate(
            dir.path.clone(),
            dir.apparent_bytes,
            dir.allocated_bytes,
            None,
            category,
            risk,
            confidence,
            historical,
        );
        candidate.reasons.push("Recursive directory usage includes descendants; this is an investigation target, not an independent cleanup amount.".into());
        if candidate.growth.is_some() {
            candidate.warnings.push("Directory identity/content continuity is not recorded; historical growth cannot be verified against this tree.".into());
        }
        candidate.manual_actions.push(if category == CandidateCategory::Cache { "Review this application's supported cache-clearing and rebuild procedure; do not blindly remove the whole tree.".into() } else { "Inspect the directory's contents and ownership before any application-supported maintenance.".into() });
        score(&mut candidate);
        selected_dirs.insert(dir.path.clone());
        candidates.push(candidate);
    }
    for (file, identity) in scan.files.iter().zip(&identities) {
        if file.allocated_bytes == 0
            || file.allocated_bytes < options.min_size
            || db_inode == Some((identity.device_id, identity.inode))
        {
            continue;
        }
        let (category, risk, confidence) = classify_file(&file.path, &caches);
        let historical = i64::try_from(identity.device_id)
            .ok()
            .zip(i64::try_from(identity.inode).ok())
            .and_then(|key| by_inode.get(&key))
            .and_then(|change| {
                growth.as_ref().map(|g| GrowthEvidence {
                    from_id: g.from_id,
                    to_id: g.to_id,
                    elapsed_ms: g.elapsed_ms,
                    kind: change.kind,
                    allocated_growth_bytes: change.allocated_growth_bytes,
                    growth_rate_bytes_per_hour: change.growth_rate_bytes_per_hour,
                    current_matches_snapshot: change.path == file.path
                        && change.current_allocated_bytes
                            == i64::try_from(file.allocated_bytes).ok(),
                    snapshots_complete: g.from_complete && g.to_complete,
                })
            });
        let mut candidate = base_candidate(
            file.path.clone(),
            file.apparent_bytes,
            file.allocated_bytes,
            Some(identity),
            category,
            risk,
            confidence,
            historical,
        );
        candidate.overlaps_with = file
            .path
            .ancestors()
            .skip(1)
            .find(|ancestor| selected_dirs.contains(*ancestor))
            .map(Path::to_path_buf);
        if candidate.overlaps_with.is_some() {
            candidate.warnings.push(
                "This file is included in a listed directory's usage; do not add the amounts."
                    .into(),
            );
        }
        if identity.link_count > 1 {
            candidate.warnings.push("Multiple hard links exist; removing this pathname alone may not free its allocated blocks.".into());
        }
        match category {
            CandidateCategory::Cache => {
                candidate.reasons.push("File is under HOME/.cache or absolute XDG_CACHE_HOME; cache ownership and regeneration need verification.".into());
                candidate.manual_actions.push("Review the application's supported cache-clearing procedure; expect regeneration or re-downloads.".into());
            }
            CandidateCategory::TemporaryFile => {
                candidate.reasons.push("Filename resembles a temporary file; name and location do not establish that it is unused.".into());
                candidate.manual_actions.push("Verify the owning application and whether the file is still needed before considering maintenance.".into());
            }
            CandidateCategory::Archive | CandidateCategory::Backup => {
                candidate.reasons.push(
                    "Filename resembles an archive or backup, which may be essential.".into(),
                );
                candidate.manual_actions.push(
                    "Verify contents, retention policy and backup requirements before any removal."
                        .into(),
                );
            }
            CandidateCategory::Log => {
                candidate.reasons.push("Conventional log filename; activity cannot be determined from a name or timestamp.".into());
                candidate.manual_actions.push("Investigate logging volume and review application-supported retention and log-rotation settings; do not delete an active log.".into());
            }
            _ => {
                candidate.reasons.push(
                    "Large regular file; size alone does not establish disposability.".into(),
                );
                candidate.manual_actions.push("Identify the file's owner and purpose before deciding whether an application-supported cleanup is appropriate.".into());
            }
        }
        if protected(&file.path) {
            candidate
                .warnings
                .push("Protected system location; do not manually delete system files.".into());
        }
        score(&mut candidate);
        candidates.push(candidate);
    }
    candidates.sort_unstable_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| b.allocated_bytes.cmp(&a.allocated_bytes))
            .then_with(|| a.path.cmp(&b.path))
    });
    let candidate_count = candidates.len();
    candidates.truncate(options.top);
    let mut deleted_open = Vec::new();
    let mut procfs_skipped_process_count = 0;
    let mut procfs_skipped_descriptor_count = 0;
    let mut procfs_raced_process_count = 0;
    let mut procfs_raced_descriptor_count = 0;
    let mut procfs_errors = Vec::new();
    if let Some(processes) = processes {
        procfs_skipped_process_count = processes.skipped_process_count;
        procfs_skipped_descriptor_count = processes.skipped_descriptor_count;
        procfs_raced_process_count = processes.raced_process_count;
        procfs_raced_descriptor_count = processes.raced_descriptor_count;
        procfs_errors = processes.errors;
        if procfs_skipped_process_count > 0 || procfs_skipped_descriptor_count > 0 {
            warnings.push("Process permissions restricted visibility; deleted-open findings may be incomplete.".into());
        }
        for file in processes.files {
            if file.allocated_bytes < options.min_size {
                continue;
            }
            deleted_open.push(DeletedFinding {
                device_id:file.device_id,inode:file.inode,allocated_bytes:file.allocated_bytes,apparent_bytes:file.apparent_bytes,
                references:file.references,scope:"system_wide_unattributed",risk:CleanupRisk::High,
                reasons:vec!["Zero-link regular file still referenced by process descriptors; not part of the directory scan totals. The original directory is not established by /proc.".into()],
                manual_actions:vec!["Investigate the process and its supported file lifecycle; releasing the final reference may reclaim blocks, but restarting or terminating a service is not automatically safe.".into()],
            });
        }
    }
    deleted_open.sort_unstable_by(|a, b| {
        b.allocated_bytes
            .cmp(&a.allocated_bytes)
            .then_with(|| (a.device_id, a.inode).cmp(&(b.device_id, b.inode)))
    });
    let deleted_open_count = deleted_open.len();
    deleted_open.truncate(options.top);
    if deleted_open_count > 0 {
        warnings.push("Deleted-open findings are system-wide, not proven to belong to the requested root or its filesystem; they are never added to scanned usage.".into());
    }
    AdvisorReport {
        root,
        allocated_bytes: scan.allocated_bytes,
        apparent_bytes: scan.apparent_bytes,
        file_count: scan.file_count,
        directory_count: scan.directory_count,
        scan_complete: scan.errors.is_empty(),
        scan_errors: scan.errors,
        candidate_count,
        candidates,
        deleted_open_count,
        deleted_open,
        procfs_skipped_process_count,
        procfs_skipped_descriptor_count,
        procfs_raced_process_count,
        procfs_raced_descriptor_count,
        procfs_errors,
        history_from_id,
        history_to_id,
        warnings,
    }
}

#[allow(clippy::too_many_arguments)]
fn base_candidate(
    path: PathBuf,
    apparent_bytes: u64,
    allocated_bytes: u64,
    identity: Option<&FileIdentity>,
    category: CandidateCategory,
    risk: CleanupRisk,
    confidence: Confidence,
    growth: Option<GrowthEvidence>,
) -> CleanupCandidate {
    let mut reasons = vec![format!(
        "Observed allocated usage: {allocated_bytes} bytes (metadata estimate, not guaranteed reclaimable)."
    )];
    let mut warnings = Vec::new();
    if let Some(evidence) = &growth {
        if evidence.current_matches_snapshot && evidence.snapshots_complete {
            if let (Some(delta), Some(rate)) = (
                evidence.allocated_growth_bytes,
                evidence.growth_rate_bytes_per_hour,
            ) {
                reasons.push(format!("Matched historical entry changed {delta:+} allocated bytes over {} ms (signed average {rate:+.1} bytes/hour).",evidence.elapsed_ms));
                if category == CandidateCategory::Log && delta > 0 && rate >= 50_000_000.0 {
                    reasons.push("Historically rapid log growth: investigate logging volume and rotation rather than deleting a possibly active log.".into());
                }
            } else {
                reasons.push(format!(
                    "Historical classification {:?} has no established write rate.",
                    evidence.kind
                ));
            }
        } else {
            warnings.push("Historical observations are incomplete or cannot be verified against the current entry; growth is not treated as current evidence.".into());
        }
    }
    if risk == CleanupRisk::High {
        warnings.push("High-risk item: no direct manual deletion is recommended.".into());
    }
    CleanupCandidate {
        category,
        path,
        apparent_bytes,
        allocated_bytes,
        device_id: identity.map(|i| i.device_id),
        inode: identity.map(|i| i.inode),
        link_count: identity.map(|i| i.link_count),
        risk,
        confidence: if growth.as_ref().is_some_and(|e| {
            e.current_matches_snapshot
                && e.snapshots_complete
                && e.growth_rate_bytes_per_hour.is_some()
        }) {
            Confidence::Strong
        } else {
            confidence
        },
        score: 0,
        score_factors: Vec::new(),
        reasons,
        manual_actions: Vec::new(),
        warnings,
        growth,
        overlaps_with: None,
    }
}
