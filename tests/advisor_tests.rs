use disk_space_detective::{
    ScanOptions,
    advisor::{
        CacheLocations, CandidateCategory, CleanupRisk, SuggestOptions, classify_file, protected,
        suggest, suggest_from,
    },
    growth::compare,
    history::HistoryDb,
    procfs::{DeletedFile, DeletedReport, DescriptorReference},
    scanner::{EntrySize, FileIdentity, ScanReport, scan_excluding},
};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Command;

fn opts() -> SuggestOptions {
    SuggestOptions {
        top: 100,
        min_size: 1,
        one_file_system: false,
        db: None,
    }
}
fn empty(root: &Path) -> ScanReport {
    ScanReport {
        root: root.to_path_buf(),
        apparent_bytes: 0,
        allocated_bytes: 0,
        file_count: 0,
        directory_count: 1,
        errors: Vec::new(),
        files: Vec::new(),
        directories: Vec::new(),
    }
}
fn candidate<'a>(
    report: &'a disk_space_detective::advisor::AdvisorReport,
    name: &str,
) -> &'a disk_space_detective::advisor::CleanupCandidate {
    report
        .candidates
        .iter()
        .find(|c| c.path.file_name().unwrap() == name)
        .unwrap()
}

#[test]
fn classification_is_component_based_and_conservative() {
    let caches = CacheLocations::new(
        Some(Path::new("/home/ayush")),
        Some(Path::new("/data/cache-root")),
    );
    assert!(protected(Path::new("/etc/hosts")));
    assert!(protected(Path::new("/usr/../etc/hosts")));
    assert!(!protected(Path::new("/etc-backup/hosts")));
    assert!(!protected(Path::new("/home/ayush/usr-data")));
    assert!(caches.contains(Path::new("/home/ayush/.cache/app/item")));
    assert!(caches.contains(Path::new("/data/cache-root/app/item")));
    assert!(!caches.contains(Path::new("/home/ayush/cache/app")));
    assert!(!caches.contains(Path::new("/home/ayush/.cache-old/item")));
    assert_eq!(
        classify_file(Path::new("/home/ayush/.cache/app/x"), &caches).1,
        CleanupRisk::Medium
    );
    assert_eq!(
        classify_file(Path::new("/home/ayush/cache/x"), &caches).1,
        CleanupRisk::Unknown
    );
    assert_eq!(
        classify_file(Path::new("/tmp/unfinished.tmp"), &caches).0,
        CandidateCategory::TemporaryFile
    );
    assert_eq!(
        classify_file(Path::new("/var/tmp/unfinished.tmp"), &caches).1,
        CleanupRisk::Unknown
    );
    assert_eq!(
        classify_file(Path::new("/home/ayush/archive.tar.gz"), &caches).0,
        CandidateCategory::Archive
    );
    assert_eq!(
        classify_file(Path::new("/home/ayush/mybackup.bak"), &caches).1,
        CleanupRisk::High
    );
    assert_eq!(
        classify_file(Path::new("/home/ayush/data.sqlite"), &caches).1,
        CleanupRisk::High
    );
    assert_eq!(
        classify_file(Path::new("/etc-backup/notes.txt"), &caches).1,
        CleanupRisk::Unknown
    );
    assert_eq!(
        classify_file(Path::new("/usr/records.log"), &caches).1,
        CleanupRisk::High
    );
}

#[test]
fn candidates_hardlinks_nested_dirs_and_json_are_explainable() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("root");
    let cache = root.join("xdg-cache");
    fs::create_dir_all(cache.join("app/nested")).unwrap();
    fs::create_dir_all(root.join("Downloads")).unwrap();
    fs::write(cache.join("app/nested/blob"), vec![1; 8192]).unwrap();
    fs::write(root.join("Downloads/archive.tar.gz"), vec![2; 4096]).unwrap();
    fs::write(root.join("state.sqlite"), vec![3; 4096]).unwrap();
    fs::write(root.join("work.tmp"), vec![4; 4096]).unwrap();
    fs::write(root.join("service.log.1"), vec![5; 4096]).unwrap();
    fs::write(root.join("z-hard"), vec![6; 4096]).unwrap();
    fs::hard_link(root.join("z-hard"), root.join("a-hard")).unwrap();
    let before = fs::metadata(root.join("state.sqlite"))
        .unwrap()
        .modified()
        .unwrap();
    let (scan, identities) = scan_excluding(&root, ScanOptions::default(), &[]).unwrap();
    let totals = scan.allocated_bytes;
    let report = suggest_from(
        scan,
        identities,
        None,
        None,
        CacheLocations::new(None, Some(&cache)),
        &opts(),
        None,
        vec![],
    );
    assert_eq!(report.allocated_bytes, totals);
    assert!(report.candidates.iter().all(|c| c.score <= 100
        && !c.reasons.is_empty()
        && !c.manual_actions.is_empty()
        && !c.score_factors.is_empty()));
    assert_eq!(candidate(&report, "app").category, CandidateCategory::Cache);
    assert!(
        !report
            .candidates
            .iter()
            .any(|c| c.path == cache || c.path == cache.join("app/nested"))
    );
    assert_eq!(
        candidate(&report, "archive.tar.gz").risk,
        CleanupRisk::Unknown
    );
    assert_eq!(candidate(&report, "state.sqlite").risk, CleanupRisk::High);
    assert_eq!(candidate(&report, "work.tmp").risk, CleanupRisk::Unknown);
    assert_eq!(
        candidate(&report, "service.log.1").category,
        CandidateCategory::Log
    );
    assert!(candidate(&report, "service.log.1").score <= 35);
    assert!(candidate(&report, "blob").overlaps_with.is_some());
    assert!(
        candidate(&report, "a-hard")
            .warnings
            .iter()
            .any(|w| w.contains("hard links"))
    );
    assert!(
        !report
            .candidates
            .iter()
            .any(|c| c.path == root.join("z-hard"))
    );
    assert_eq!(
        fs::metadata(root.join("state.sqlite"))
            .unwrap()
            .modified()
            .unwrap(),
        before
    );
    let json = serde_json::to_value(&report).unwrap();
    assert!(json["candidates"].is_array());
    assert!(
        json["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap().contains("not guaranteed"))
    );
}

#[test]
fn ranking_is_stable_and_size_risk_history_are_separate() {
    let root = Path::new("/home/user");
    let mut scan = empty(root);
    for (path, bytes) in [
        ("a.bin", 1_048_575),
        ("b.bin", 1_048_576),
        ("c.bin", 1_048_576),
        ("big.db", 1_073_741_824),
    ] {
        scan.files.push(EntrySize {
            path: root.join(path),
            allocated_bytes: bytes,
            apparent_bytes: bytes,
        });
    }
    scan.file_count = 4;
    let ids = (1..=4)
        .map(|n| FileIdentity {
            device_id: 1,
            inode: n,
            link_count: 1,
        })
        .collect();
    let caches = CacheLocations::new(None, None);
    let report = suggest_from(scan, ids, None, None, caches, &opts(), None, vec![]);
    let a = candidate(&report, "a.bin");
    let b = candidate(&report, "b.bin");
    let c = candidate(&report, "c.bin");
    assert!(b.score > a.score);
    assert_eq!(b.score, c.score);
    assert!(
        report
            .candidates
            .iter()
            .position(|v| v.path == b.path)
            .unwrap()
            < report
                .candidates
                .iter()
                .position(|v| v.path == c.path)
                .unwrap()
    );
    assert_eq!(candidate(&report, "big.db").risk, CleanupRisk::High);
    assert!(candidate(&report, "big.db").score < b.score);
    assert!(a.score_factors.iter().any(|f| f.contains("+0")));
    let filtered = suggest_from(
        ScanReport {
            root: root.into(),
            apparent_bytes: 0,
            allocated_bytes: 0,
            file_count: 1,
            directory_count: 1,
            errors: vec![],
            files: vec![EntrySize {
                path: root.join("exact.bin"),
                apparent_bytes: 4096,
                allocated_bytes: 4096,
            }],
            directories: vec![],
        },
        vec![FileIdentity {
            device_id: 1,
            inode: 11,
            link_count: 1,
        }],
        None,
        None,
        CacheLocations::new(None, None),
        &SuggestOptions {
            min_size: 4096,
            ..opts()
        },
        None,
        vec![],
    );
    assert_eq!(filtered.candidate_count, 1);
    let above = suggest_from(
        ScanReport {
            root: root.into(),
            apparent_bytes: 0,
            allocated_bytes: 0,
            file_count: 1,
            directory_count: 1,
            errors: vec![],
            files: vec![EntrySize {
                path: root.join("exact.bin"),
                apparent_bytes: 4096,
                allocated_bytes: 4096,
            }],
            directories: vec![],
        },
        vec![FileIdentity {
            device_id: 1,
            inode: 11,
            link_count: 1,
        }],
        None,
        None,
        CacheLocations::new(None, None),
        &SuggestOptions {
            min_size: 4097,
            ..opts()
        },
        None,
        vec![],
    );
    assert_eq!(above.candidate_count, 0);
}

#[test]
fn compatible_history_enriches_only_matched_current_files() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("root");
    fs::create_dir(&root).unwrap();
    let log = root.join("app.log");
    let replacement = root.join("replace.log");
    fs::write(&log, vec![1; 4096]).unwrap();
    fs::write(&replacement, vec![2; 4096]).unwrap();
    let mut db = HistoryDb::open(&temp.path().join("history.db")).unwrap();
    let from = db.snapshot_at(&root, false, 1_700_000_000_000).unwrap();
    OpenOptions::new()
        .append(true)
        .open(&log)
        .unwrap()
        .write_all(&vec![3; 8192])
        .unwrap();
    fs::write(root.join("replacement-tmp"), vec![2; 8192]).unwrap();
    fs::rename(root.join("replacement-tmp"), &replacement).unwrap();
    fs::write(root.join("new.log"), vec![4; 8192]).unwrap();
    let to = db.snapshot_at(&root, false, 1_700_000_000_100).unwrap();
    let growth = compare(
        &db.load(from.id).unwrap().unwrap(),
        &db.load(to.id).unwrap().unwrap(),
    )
    .unwrap();
    let (scan, ids) = scan_excluding(&root, ScanOptions::default(), &[]).unwrap();
    let report = suggest_from(
        scan,
        ids,
        Some(growth),
        None,
        CacheLocations::new(None, None),
        &opts(),
        None,
        vec![],
    );
    assert_eq!(
        (report.history_from_id, report.history_to_id),
        (Some(from.id), Some(to.id))
    );
    let matched = candidate(&report, "app.log");
    assert_eq!(
        matched.growth.as_ref().unwrap().allocated_growth_bytes,
        Some(8192)
    );
    assert!(
        matched
            .reasons
            .iter()
            .any(|r| r.contains("Historically rapid"))
    );
    assert_eq!(matched.risk, CleanupRisk::High);
    assert!(matched.score <= 35);
    assert!(
        candidate(&report, "replace.log")
            .growth
            .as_ref()
            .unwrap()
            .growth_rate_bytes_per_hour
            .is_none()
    );
    assert!(
        candidate(&report, "new.log")
            .growth
            .as_ref()
            .unwrap()
            .growth_rate_bytes_per_hour
            .is_none()
    );
    let (scan, ids) = scan_excluding(&root, ScanOptions::default(), &[]).unwrap();
    let no_history = suggest_from(
        scan,
        ids,
        None,
        None,
        CacheLocations::new(None, None),
        &opts(),
        None,
        vec![],
    );
    assert!(candidate(&no_history, "app.log").score <= matched.score);
}

#[test]
fn deleted_open_references_are_system_wide_and_not_summed() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("root");
    fs::create_dir(&root).unwrap();
    let scan = empty(&root);
    let process = DeletedReport {
        unique_file_count: 1,
        descriptor_reference_count: 2,
        process_count: 2,
        total_apparent_bytes: 4096,
        total_allocated_bytes: 4096,
        skipped_process_count: 2,
        raced_process_count: 1,
        skipped_descriptor_count: 1,
        raced_descriptor_count: 1,
        errors: vec!["permission denied".into()],
        files: vec![DeletedFile {
            device_id: 99,
            inode: 42,
            link_count: 0,
            apparent_bytes: 4096,
            allocated_bytes: 4096,
            references: vec![
                DescriptorReference {
                    pid: 10,
                    process_name: "one".into(),
                    fd: 3,
                    last_known_path: Some(PathBuf::from("/elsewhere/log (deleted)")),
                },
                DescriptorReference {
                    pid: 11,
                    process_name: "two".into(),
                    fd: 4,
                    last_known_path: None,
                },
            ],
        }],
    };
    let report = suggest_from(
        scan,
        vec![],
        None,
        Some(process),
        CacheLocations::new(None, None),
        &opts(),
        None,
        vec![],
    );
    assert_eq!(report.allocated_bytes, 0);
    assert_eq!(report.deleted_open_count, 1);
    assert_eq!(report.deleted_open[0].references.len(), 2);
    assert_eq!(report.deleted_open[0].scope, "system_wide_unattributed");
    assert_eq!(report.procfs_skipped_process_count, 2);
    assert!(report.warnings.iter().any(|w| w.contains("permissions")));
    assert!(report.warnings.iter().any(|w| w.contains("not proven")));
}

#[test]
fn real_deleted_open_file_and_missing_root_are_handled() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("root");
    fs::create_dir(&root).unwrap();
    assert!(suggest(&root.join("missing"), &opts()).is_err());
    let held_path = temp.path().join("held.log");
    fs::write(&held_path, vec![1; 8192]).unwrap();
    let held = File::open(&held_path).unwrap();
    let duplicate = File::open(format!("/proc/self/fd/{}", held.as_raw_fd())).unwrap();
    let meta = held.metadata().unwrap();
    fs::remove_file(&held_path).unwrap();
    let report = suggest(&root, &opts()).unwrap();
    let found = report
        .deleted_open
        .iter()
        .find(|f| (f.device_id, f.inode) == (meta.dev(), meta.ino()))
        .unwrap();
    assert!(
        found
            .references
            .iter()
            .filter(|r| r.pid == std::process::id())
            .count()
            >= 2
    );
    assert_eq!(found.allocated_bytes, meta.blocks() * 512);
    assert_eq!(report.allocated_bytes, 0);
    drop(duplicate);
    drop(held);
}

#[test]
fn db_inside_root_is_protected_and_no_history_is_created() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("root");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("user.zip"), vec![3; 4096]).unwrap();
    let db_path = root.join("state/history.db");
    let mut db = HistoryDb::open(&db_path).unwrap();
    db.snapshot_at(&root, false, 1_700_000_000_000).unwrap();
    db.snapshot_at(&root, false, 1_700_000_001_000).unwrap();
    drop(db);
    let before = fs::metadata(&db_path).unwrap();
    let report = suggest(
        &root,
        &SuggestOptions {
            db: Some(db_path.clone()),
            ..opts()
        },
    )
    .unwrap();
    let after = fs::metadata(&db_path).unwrap();
    assert_eq!(before.len(), after.len());
    assert_eq!(before.modified().unwrap(), after.modified().unwrap());
    assert_eq!(report.file_count, 1);
    assert!(report.history_from_id.is_some() && report.history_to_id.is_some());
    assert!(!report.candidates.iter().any(|c| c.path == db_path));
    let reopened = HistoryDb::open_readonly(&db_path).unwrap();
    assert_eq!(reopened.history(&root, 10).unwrap().len(), 2);
    let absent = temp.path().join("does-not-exist.db");
    let no_history = suggest(
        &root,
        &SuggestOptions {
            db: Some(absent.clone()),
            ..opts()
        },
    )
    .unwrap();
    assert!(!absent.exists());
    assert!(no_history.warnings.iter().any(|w| w.contains("No history")));
}

#[test]
fn non_utf8_paths_cli_json_and_existing_commands() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("root");
    fs::create_dir(&root).unwrap();
    let odd = std::ffi::OsString::from_vec(vec![b'x', 0xff]);
    fs::write(root.join(&odd), vec![1; 4096]).unwrap();
    let db = temp.path().join("missing.db");
    let report = suggest(
        &root,
        &SuggestOptions {
            db: Some(db.clone()),
            ..opts()
        },
    )
    .unwrap();
    assert!(report.candidates.iter().any(|c| c.path == root.join(&odd)));
    let bin = env!("CARGO_BIN_EXE_detective");
    let output = Command::new(bin)
        .arg("suggest")
        .arg(&root)
        .args(["--min-size", "0", "--json", "--db"])
        .arg(&db)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        json["candidates"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["path"].as_str().unwrap().contains('x'))
    );
    assert!(!db.exists());
    assert!(
        !Command::new(bin)
            .args(["suggest", "--top", "0"])
            .arg(&root)
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(
        !Command::new(bin)
            .args(["suggest", "--min-size", "bad"])
            .arg(&root)
            .output()
            .unwrap()
            .status
            .success()
    );
    let scan = Command::new(bin)
        .arg("scan")
        .arg(&root)
        .arg("--json")
        .output()
        .unwrap();
    assert!(scan.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&scan.stdout).unwrap()["file_count"],
        1
    );
    assert!(
        Command::new(bin)
            .args([
                "open-deleted",
                "--pid",
                &std::process::id().to_string(),
                "--json"
            ])
            .output()
            .unwrap()
            .status
            .success()
    );
}

#[test]
fn incompatible_and_incomplete_history_never_supply_a_growth_bonus() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("root");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("app.log"), vec![1; 4096]).unwrap();
    let db_path = temp.path().join("history.db");
    let mut db = HistoryDb::open(&db_path).unwrap();
    db.snapshot_at(&root, false, 1_700_000_000_000).unwrap();
    OpenOptions::new()
        .append(true)
        .open(root.join("app.log"))
        .unwrap()
        .write_all(&vec![1; 8192])
        .unwrap();
    let second = db.snapshot_at(&root, false, 1_700_000_000_100).unwrap();
    let incompatible = suggest(
        &root,
        &SuggestOptions {
            db: Some(db_path.clone()),
            one_file_system: true,
            ..opts()
        },
    )
    .unwrap();
    assert!(incompatible.history_to_id.is_none());
    assert!(
        incompatible
            .warnings
            .iter()
            .any(|w| w.contains("compatible"))
    );
    db.connection()
        .execute(
            "UPDATE snapshots SET complete=0,error_count=1 WHERE id=?1",
            [second.id],
        )
        .unwrap();
    db.connection()
        .execute(
            "INSERT INTO scan_errors(snapshot_id,message) VALUES (?1,'test permission failure')",
            [second.id],
        )
        .unwrap();
    drop(db);
    let partial = suggest(
        &root,
        &SuggestOptions {
            db: Some(db_path.clone()),
            ..opts()
        },
    )
    .unwrap();
    assert!(partial.warnings.iter().any(|w| w.contains("incomplete")));
    let log = candidate(&partial, "app.log");
    assert!(!log.growth.as_ref().unwrap().snapshots_complete);
    assert!(log.score_factors.iter().any(|s| s.contains("+0")));
    assert!(log.warnings.iter().any(|s| s.contains("incomplete")));
}

#[test]
fn stale_history_renames_and_database_hardlinks_are_not_misleading() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("root");
    fs::create_dir(&root).unwrap();
    let db_path = root.join("history.db");
    let file = root.join("before.log");
    fs::write(&file, vec![1; 4096]).unwrap();
    let mut db = HistoryDb::open(&db_path).unwrap();
    db.snapshot_at(&root, false, 1_700_000_000_000).unwrap();
    let renamed = root.join("after.log");
    fs::rename(&file, &renamed).unwrap();
    OpenOptions::new()
        .append(true)
        .open(&renamed)
        .unwrap()
        .write_all(&vec![2; 4096])
        .unwrap();
    db.snapshot_at(&root, false, 1_700_000_000_100).unwrap();
    drop(db);
    let report = suggest(
        &root,
        &SuggestOptions {
            db: Some(db_path.clone()),
            ..opts()
        },
    )
    .unwrap();
    let renamed_candidate = candidate(&report, "after.log");
    assert_eq!(
        renamed_candidate.growth.as_ref().unwrap().kind,
        disk_space_detective::growth::ChangeKind::Renamed
    );
    assert!(
        renamed_candidate
            .growth
            .as_ref()
            .unwrap()
            .current_matches_snapshot
    );
    fs::hard_link(&db_path, root.join("history-shadow.db")).unwrap();
    let linked = suggest(
        &root,
        &SuggestOptions {
            db: Some(db_path.clone()),
            ..opts()
        },
    )
    .unwrap();
    assert!(
        !linked
            .candidates
            .iter()
            .any(|c| c.path == root.join("history-shadow.db"))
    );
    assert!(
        linked
            .warnings
            .iter()
            .any(|w| w.contains("hard link to DiskSentry"))
    );
    OpenOptions::new()
        .append(true)
        .open(&renamed)
        .unwrap()
        .write_all(&vec![3; 4096])
        .unwrap();
    let stale = suggest(
        &root,
        &SuggestOptions {
            db: Some(db_path),
            ..opts()
        },
    )
    .unwrap();
    assert!(
        !candidate(&stale, "after.log")
            .growth
            .as_ref()
            .unwrap()
            .current_matches_snapshot
    );
    assert!(
        candidate(&stale, "after.log")
            .score_factors
            .iter()
            .any(|s| s.contains("+0"))
    );
}

#[test]
fn partial_scan_and_symlink_root_are_reported() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("root");
    fs::create_dir(&root).unwrap();
    let private = root.join("private");
    fs::create_dir(&private).unwrap();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o000)).unwrap();
    let restricted = fs::read_dir(&private).is_err();
    let report = suggest(
        &root,
        &SuggestOptions {
            db: Some(temp.path().join("absent.db")),
            ..opts()
        },
    )
    .unwrap();
    if restricted {
        assert!(!report.scan_complete);
        assert!(!report.scan_errors.is_empty());
        assert!(report.warnings.iter().any(|w| w.contains("incomplete")));
    }
    fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).unwrap();
    std::os::unix::fs::symlink(&root, temp.path().join("link")).unwrap();
    assert!(suggest(&temp.path().join("link"), &opts()).is_err());
}

#[test]
fn same_sized_replacement_directory_never_gets_verified_growth_bonus() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("root");
    let app = root.join(".cache/app");
    fs::create_dir_all(&app).unwrap();
    let original = app.join("original.bin");
    fs::write(&original, vec![1; 4096]).unwrap();
    let mut db = HistoryDb::open(&temp.path().join("history.db")).unwrap();
    let first = db.snapshot_at(&root, false, 1_700_000_000_000).unwrap();
    OpenOptions::new()
        .append(true)
        .open(&original)
        .unwrap()
        .write_all(&vec![2; 4096])
        .unwrap();
    let second = db.snapshot_at(&root, false, 1_700_000_001_000).unwrap();
    fs::rename(&app, temp.path().join("former-app")).unwrap();
    fs::create_dir(&app).unwrap();
    fs::write(app.join("replacement.bin"), vec![3; 8192]).unwrap();
    let (scan, identities) = scan_excluding(&root, ScanOptions::default(), &[]).unwrap();
    let growth = compare(
        &db.load(first.id).unwrap().unwrap(),
        &db.load(second.id).unwrap().unwrap(),
    )
    .unwrap();
    let report = suggest_from(
        scan,
        identities,
        Some(growth),
        None,
        CacheLocations::new(Some(&root), None),
        &opts(),
        None,
        vec![],
    );
    let app_candidate = candidate(&report, "app");
    assert!(
        !app_candidate
            .growth
            .as_ref()
            .unwrap()
            .current_matches_snapshot
    );
    assert!(
        app_candidate
            .warnings
            .iter()
            .any(|warning| warning.contains("continuity"))
    );
    assert!(
        !app_candidate
            .score_factors
            .iter()
            .any(|factor| factor.contains("historical growth"))
    );
}
