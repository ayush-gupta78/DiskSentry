use disk_space_detective::{
    growth::{ChangeKind, compare},
    history::HistoryDb,
};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::Command;

const T: i64 = 1_700_000_000_000;

fn entry<'a>(
    changes: &'a [disk_space_detective::growth::FileChange],
    name: &str,
) -> &'a disk_space_detective::growth::FileChange {
    changes
        .iter()
        .find(|change| change.path.file_name().unwrap() == name)
        .unwrap()
}

#[test]
fn snapshots_persist_growth_logs_and_directory_aggregation() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    let logs = root.join("logs");
    fs::create_dir_all(&logs).unwrap();
    let log = logs.join("app.log");
    let shrinking = root.join("shrink.log");
    fs::write(&log, vec![b'a'; 4096]).unwrap();
    fs::write(&shrinking, vec![b'b'; 16384]).unwrap();
    let mut db = HistoryDb::open(&dir.path().join("history.db")).unwrap();
    assert_eq!(
        db.connection()
            .query_row("PRAGMA foreign_keys", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert_eq!(
        db.connection()
            .query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        1
    );
    let one = db.snapshot_at(&root, false, T).unwrap();
    assert!(one.complete);
    let prior = db.load(one.id).unwrap().unwrap();
    assert_eq!(prior.files.len(), 2);
    let initial_log = prior
        .files
        .iter()
        .find(|f| f.relative_path == Path::new("logs/app.log"))
        .unwrap();
    assert_eq!(
        (
            initial_log.device_id,
            initial_log.inode,
            initial_log.link_count
        ),
        (
            fs::metadata(&log).unwrap().dev() as i64,
            fs::metadata(&log).unwrap().ino() as i64,
            1
        )
    );
    OpenOptions::new()
        .append(true)
        .open(&log)
        .unwrap()
        .write_all(&vec![b'c'; 8192])
        .unwrap();
    fs::write(&shrinking, vec![b'b'; 4096]).unwrap();
    fs::write(root.join("new.log"), vec![b'd'; 8192]).unwrap();
    let two = db.snapshot_at(&root, false, T + 3_600_000).unwrap();
    assert_eq!(two.file_count, 3);
    let previous = db.load(one.id).unwrap().unwrap();
    let current = db.load(two.id).unwrap().unwrap();
    let mut growth = compare(&previous, &current).unwrap();
    assert_eq!(growth.elapsed_ms, 3_600_000);
    assert_eq!(
        growth.total_allocated_change_bytes,
        i128::from(two.total_allocated_bytes - one.total_allocated_bytes)
    );
    assert_eq!(
        growth.average_rate_bytes_per_hour,
        growth.total_allocated_change_bytes as f64
    );
    assert_eq!(entry(&growth.files, "app.log").kind, ChangeKind::Growing);
    assert_eq!(
        entry(&growth.files, "app.log").allocated_growth_bytes,
        Some(8192)
    );
    assert_eq!(
        entry(&growth.files, "shrink.log").kind,
        ChangeKind::Shrinking
    );
    assert_eq!(entry(&growth.files, "new.log").kind, ChangeKind::New);
    let logs_dir = growth.directories.iter().find(|d| d.path == logs).unwrap();
    assert_eq!(logs_dir.allocated_growth_bytes, Some(8192));
    growth.select(20, 0, false, 8192.0);
    assert_eq!(growth.rapid_logs.len(), 1);
    assert_eq!(growth.rapid_logs[0].path, log);
    assert_eq!(
        growth.rapid_logs[0].growth_rate_bytes_per_hour,
        Some(8192.0)
    );
    let json: serde_json::Value = serde_json::to_value(&growth).unwrap();
    assert_eq!(json["rapid_logs"][0]["allocated_growth_bytes"], 8192);
    growth.select(20, 8193, false, 8192.0);
    assert!(growth.rapid_logs.is_empty());
    let reopened = HistoryDb::open(&dir.path().join("history.db")).unwrap();
    let history = reopened.history(&root, 1).unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(
        history[0].allocated_change_bytes,
        Some(growth.total_allocated_change_bytes)
    );
    assert!(history[0].timestamp_utc.ends_with('Z'));
}

#[test]
fn identity_rename_replacement_hardlinks_and_missing() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("data");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("to-rename.log"), vec![1; 4096]).unwrap();
    fs::write(root.join("replace.log"), vec![2; 4096]).unwrap();
    fs::write(root.join("missing.log"), vec![3; 4096]).unwrap();
    fs::write(root.join("z-hard"), vec![4; 4096]).unwrap();
    let mut db = HistoryDb::open(&dir.path().join("history.db")).unwrap();
    let previous = db.snapshot_at(&root, false, T).unwrap();
    fs::rename(root.join("to-rename.log"), root.join("renamed.log")).unwrap();
    fs::write(root.join("replacement-tmp"), vec![5; 8192]).unwrap();
    fs::rename(root.join("replacement-tmp"), root.join("replace.log")).unwrap();
    fs::remove_file(root.join("missing.log")).unwrap();
    fs::hard_link(root.join("z-hard"), root.join("a-hard")).unwrap();
    let current = db.snapshot_at(&root, false, T + 7_200_000).unwrap();
    let old = db.load(previous.id).unwrap().unwrap();
    let now = db.load(current.id).unwrap().unwrap();
    assert_eq!(now.snapshot.file_count, old.snapshot.file_count); // one missing, one new hard-link name
    let growth = compare(&old, &now).unwrap();
    let rename = entry(&growth.files, "renamed.log");
    assert_eq!(rename.kind, ChangeKind::Renamed);
    assert_eq!(
        rename.previous_path.as_deref(),
        Some(root.join("to-rename.log").as_path())
    );
    let replacement = entry(&growth.files, "replace.log");
    assert_eq!(replacement.kind, ChangeKind::Replaced);
    assert!(replacement.growth_rate_bytes_per_hour.is_none());
    assert_ne!(replacement.previous_inode, replacement.inode);
    assert_eq!(
        entry(&growth.files, "missing.log").kind,
        ChangeKind::Missing
    );
    assert_eq!(
        entry(&growth.files, "a-hard").kind,
        ChangeKind::AttributionChanged
    );
    assert_eq!(
        entry(&growth.files, "a-hard").allocated_growth_bytes,
        Some(0)
    );
    assert_eq!(
        now.files
            .iter()
            .filter(|f| f.relative_path == Path::new("a-hard")
                || f.relative_path == Path::new("z-hard"))
            .count(),
        1
    );
}

#[test]
fn partial_scans_and_invalid_intervals() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("data");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("old.log"), b"old").unwrap();
    let mut db = HistoryDb::open(&dir.path().join("history.db")).unwrap();
    let first = db.snapshot_at(&root, false, T).unwrap();
    fs::remove_file(root.join("old.log")).unwrap();
    let second = db.snapshot_at(&root, false, T).unwrap();
    let third = db.snapshot_at(&root, false, T - 1000).unwrap();
    assert!(
        compare(
            &db.load(first.id).unwrap().unwrap(),
            &db.load(second.id).unwrap().unwrap()
        )
        .is_err()
    );
    assert!(
        compare(
            &db.load(first.id).unwrap().unwrap(),
            &db.load(third.id).unwrap().unwrap()
        )
        .is_err()
    );
    let fourth = db.snapshot_at(&root, false, T + 3_600_000).unwrap();
    db.connection()
        .execute(
            "UPDATE snapshots SET complete=0,error_count=1 WHERE id=?1",
            [fourth.id],
        )
        .unwrap();
    db.connection().execute("INSERT INTO scan_errors(snapshot_id,message) VALUES (?1,'simulated unreadable subtree')",[fourth.id]).unwrap();
    let report = compare(
        &db.load(first.id).unwrap().unwrap(),
        &db.load(fourth.id).unwrap().unwrap(),
    )
    .unwrap();
    assert_eq!(report.total_allocated_change_bytes, -4096);
    assert_eq!(report.average_rate_bytes_per_hour, -4096.0);
    assert!(!report.warnings.is_empty());
    let missing = entry(&report.files, "old.log");
    assert_eq!(missing.kind, ChangeKind::UncertainMissing);
    assert_eq!(missing.allocated_growth_bytes, None);
    let mut report = report;
    report.select(10, 0, false, 0.0);
    assert!(
        report
            .files
            .iter()
            .any(|f| f.kind == ChangeKind::UncertainMissing)
    );
    assert_eq!(
        db.history(&root, 1).unwrap()[0].errors,
        vec!["simulated unreadable subtree"]
    );
}

#[test]
fn database_inside_root_is_excluded_and_settings_are_isolated() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("data"), vec![0; 4096]).unwrap();
    let db_path = root.join("state/history.db");
    let mut db = HistoryDb::open(&db_path).unwrap();
    let first = db.snapshot_at(root, false, T).unwrap();
    assert_eq!(first.file_count, 1);
    assert_eq!(first.total_allocated_bytes, 4096);
    fs::write(root.join("state/history.db-shm"), vec![0; 4096]).unwrap();
    let second = db.snapshot_at(root, false, T + 3_600_000).unwrap();
    assert_eq!(second.total_allocated_bytes, first.total_allocated_bytes);
    let third = db.snapshot_at(root, true, T + 7_200_000).unwrap();
    assert!(
        db.select_pair(root, Some(first.id), Some(third.id))
            .is_err()
    );
    assert!(
        db.select_pair(root, Some(first.id), Some(second.id))
            .is_ok()
    );
    assert!(db.select_pair(root, None, None).is_err()); // latest has no compatible predecessor
    let other = dir.path().join("other");
    fs::create_dir(&other).unwrap();
    let fourth = db.snapshot_at(&other, false, T + 10_800_000).unwrap();
    assert_eq!(db.history(&other, 10).unwrap().len(), 1);
    assert_eq!(db.history(root, 10).unwrap().len(), 3);
    assert!(
        db.select_pair(root, Some(first.id), Some(fourth.id))
            .is_err()
    );
    assert!(
        db.select_pair(root, Some(999_999), Some(second.id))
            .is_err()
    );
    assert_eq!(
        fs::metadata(&db_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn database_integrity_version_and_rollback() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("history.db");
    let db = HistoryDb::open(&db_path).unwrap();
    assert!(db.connection().execute("INSERT INTO snapshots(root_id,timestamp_ms,total_allocated_bytes,total_apparent_bytes,file_count,directory_count,error_count,complete) VALUES (999,0,0,0,0,0,0,1)",[]).is_err());
    db.connection().execute_batch("BEGIN; INSERT INTO monitored_roots(path,one_file_system) VALUES (X'2f746d70',0); ROLLBACK;").unwrap();
    assert_eq!(
        db.connection()
            .query_row("SELECT count(*) FROM monitored_roots", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    drop(db);
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    conn.execute_batch("PRAGMA user_version=42").unwrap();
    drop(conn);
    assert!(HistoryDb::open(&db_path).is_err());
    let invalid = dir.path().join("unversioned.db");
    let conn = rusqlite::Connection::open(&invalid).unwrap();
    conn.execute_batch("CREATE TABLE valuable(x)").unwrap();
    drop(conn);
    assert!(HistoryDb::open(&invalid).is_err());
    assert!(HistoryDb::open(dir.path()).is_err());
    let corrupt = dir.path().join("corrupt.db");
    fs::write(&corrupt, b"not sqlite").unwrap();
    assert!(HistoryDb::open(&corrupt).is_err());
}

#[test]
fn cli_empty_history_and_invalid_selection() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    fs::create_dir(&root).unwrap();
    let db = dir.path().join("history.db");
    let bin = env!("CARGO_BIN_EXE_detective");
    let history = Command::new(bin)
        .arg("history")
        .arg(&root)
        .arg("--db")
        .arg(&db)
        .output()
        .unwrap();
    assert!(history.status.success());
    assert!(String::from_utf8_lossy(&history.stdout).contains("No snapshots yet"));
    let growth = Command::new(bin)
        .arg("growth")
        .arg(&root)
        .arg("--db")
        .arg(&db)
        .output()
        .unwrap();
    assert!(!growth.status.success());
    assert!(String::from_utf8_lossy(&growth.stderr).contains("snapshot"));
    let one = Command::new(bin)
        .arg("snapshot")
        .arg(&root)
        .arg("--db")
        .arg(&db)
        .arg("--json")
        .output()
        .unwrap();
    assert!(one.status.success());
    let json: serde_json::Value = serde_json::from_slice(&one.stdout).unwrap();
    assert_eq!(json["snapshot"]["file_count"], 0);
    for args in [
        vec!["growth", "--min-rate", "abc"],
        vec!["growth", "--from-id", "1"],
        vec!["history", "--limit", "0"],
    ] {
        assert!(
            !Command::new(bin)
                .args(args)
                .arg(&root)
                .output()
                .unwrap()
                .status
                .success()
        );
    }
}

#[test]
fn partial_scan_is_persisted_when_permissions_restrict_access() {
    let dir = tempfile::tempdir().unwrap();
    let private = dir.path().join("private");
    fs::create_dir(&private).unwrap();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o000)).unwrap();
    let restricted = fs::read_dir(&private).is_err();
    let mut db = HistoryDb::open(&dir.path().join("history.db")).unwrap();
    let snapshot = db.snapshot_at(dir.path(), false, T).unwrap();
    if restricted {
        assert!(!snapshot.complete);
        assert!(snapshot.error_count > 0);
        assert_eq!(
            db.load(snapshot.id).unwrap().unwrap().snapshot.errors.len(),
            snapshot.error_count as usize
        );
    }
    fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn non_utf8_paths_are_stored_losslessly_and_symlink_root_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    fs::create_dir(&root).unwrap();
    let name = std::ffi::OsString::from_vec(vec![b'X', 0xff]);
    fs::write(root.join(&name), b"raw").unwrap();
    std::os::unix::fs::symlink(&root, dir.path().join("alias")).unwrap();
    let mut db = HistoryDb::open(&dir.path().join("history.db")).unwrap();
    assert!(db.snapshot_at(&dir.path().join("alias"), false, T).is_err());
    let snapshot = db.snapshot_at(&root, false, T).unwrap();
    assert_eq!(
        db.load(snapshot.id).unwrap().unwrap().files[0].relative_path,
        Path::new(&name)
    );
    assert!(
        serde_json::to_string(&snapshot)
            .unwrap()
            .contains("timestamp_utc")
    );
}

#[test]
fn default_xdg_state_path_persists_between_cli_runs() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    fs::create_dir(&root).unwrap();
    let state = dir.path().join("state");
    let bin = env!("CARGO_BIN_EXE_detective");
    let snapshot = Command::new(bin)
        .args(["snapshot", root.to_str().unwrap(), "--json"])
        .env("XDG_STATE_HOME", &state)
        .output()
        .unwrap();
    assert!(
        snapshot.status.success(),
        "{}",
        String::from_utf8_lossy(&snapshot.stderr)
    );
    let history = Command::new(bin)
        .args(["history", root.to_str().unwrap(), "--json"])
        .env("XDG_STATE_HOME", &state)
        .output()
        .unwrap();
    assert!(history.status.success());
    let value: serde_json::Value = serde_json::from_slice(&history.stdout).unwrap();
    assert_eq!(value["snapshots"].as_array().unwrap().len(), 1);
    let db = state.join("disksentry/history.db");
    assert!(db.exists());
    assert_eq!(
        fs::metadata(db).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn sqlite_page_limit_rolls_back_an_interrupted_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    fs::create_dir(&root).unwrap();
    let db_path = dir.path().join("history.db");
    let mut db = HistoryDb::open(&db_path).unwrap();
    let first = db.snapshot_at(&root, false, T).unwrap();
    for i in 0..500 {
        fs::File::create(root.join(format!("file-{i:04}"))).unwrap();
    }
    let pages: i64 = db
        .connection()
        .query_row("PRAGMA page_count", [], |row| row.get(0))
        .unwrap();
    db.connection()
        .pragma_update(None, "max_page_count", pages)
        .unwrap();
    assert!(db.snapshot_at(&root, false, T + 1000).is_err());
    let history = db.history(&root, 10).unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].id, first.id);
    drop(db);
    assert_eq!(
        HistoryDb::open(&db_path)
            .unwrap()
            .history(&root, 10)
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn readonly_history_refuses_wal_before_creating_sidecars() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    fs::create_dir(&root).unwrap();
    let path = dir.path().join("history.db");
    let mut db = HistoryDb::open(&path).unwrap();
    db.snapshot_at(&root, false, T).unwrap();
    db.connection()
        .execute_batch("PRAGMA journal_mode=WAL;")
        .unwrap();
    drop(db);
    assert!(!path.with_file_name("history.db-wal").exists());
    assert!(!path.with_file_name("history.db-shm").exists());
    assert!(HistoryDb::open_readonly(&path).is_err());
    assert!(!path.with_file_name("history.db-wal").exists());
    assert!(!path.with_file_name("history.db-shm").exists());
}

#[test]
fn rejected_existing_database_does_not_change_its_permissions_or_contents() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("unrelated.txt");
    fs::write(&path, b"not SQLite").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(HistoryDb::open(&path).is_err());
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o644
    );
    assert_eq!(fs::read(&path).unwrap(), b"not SQLite");
}

#[test]
fn relocated_inode_cannot_also_supply_replacement_growth_baseline() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    fs::create_dir(&root).unwrap();
    let old = root.join("a.log");
    fs::write(&old, vec![1; 4096]).unwrap();
    let mut db = HistoryDb::open(&dir.path().join("history.db")).unwrap();
    let first = db.snapshot_at(&root, false, T).unwrap();
    fs::rename(&old, root.join("b.log")).unwrap();
    fs::write(&old, vec![2; 8192]).unwrap();
    let second = db.snapshot_at(&root, false, T + 1000).unwrap();
    let report = compare(
        &db.load(first.id).unwrap().unwrap(),
        &db.load(second.id).unwrap().unwrap(),
    )
    .unwrap();
    assert_eq!(report.total_allocated_change_bytes, 8192);
    assert_eq!(entry(&report.files, "b.log").kind, ChangeKind::Renamed);
    let replacement = entry(&report.files, "a.log");
    assert_eq!(replacement.kind, ChangeKind::Replaced);
    assert_eq!(replacement.allocated_growth_bytes, None);
    assert_eq!(replacement.growth_rate_bytes_per_hour, None);
}
