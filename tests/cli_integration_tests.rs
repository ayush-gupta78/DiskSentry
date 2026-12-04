use serde_json::Value;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::process::{Command, Output, Stdio};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_detective"))
        .args(args)
        .output()
        .unwrap()
}

fn json(output: &Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let documents: Vec<Value> = serde_json::Deserializer::from_slice(&output.stdout)
        .into_iter::<Value>()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(documents.len(), 1, "exactly one stdout JSON document");
    documents.into_iter().next().unwrap()
}

#[test]
fn all_help_version_and_invalid_arguments() {
    let help = run(&["--help"]);
    assert!(help.status.success());
    for command in [
        "scan",
        "open-deleted",
        "snapshot",
        "history",
        "growth",
        "suggest",
    ] {
        let output = run(&[command, "--help"]);
        assert!(output.status.success(), "{command}");
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(
            text.contains("Usage:") && text.contains(command),
            "{command}"
        );
        assert!(text.contains("--json"), "{command}");
    }
    let version = run(&["--version"]);
    assert!(version.status.success());
    assert!(String::from_utf8_lossy(&version.stdout).contains(env!("CARGO_PKG_VERSION")));
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().to_str().unwrap();
    for args in [
        vec!["scan", root, "--top", "0"],
        vec!["scan", root, "--min-size", "-1"],
        vec!["scan", root, "--min-size", "100XP"],
        vec!["scan", root, "--min-size", "18446744073709551615TB"],
        vec!["open-deleted", "--pid", "0"],
        vec!["open-deleted", "--pid", "not-a-pid"],
        vec!["history", root, "--limit", "10001"],
        vec!["scan", root, "--top", "18446744073709551615"],
        vec!["history", root, "--limit", "0"],
        vec!["growth", root, "--from-id", "1"],
        vec!["growth", root, "--from-id", "-1", "--to-id", "2"],
        vec!["growth", root, "--min-rate", "broken"],
        vec!["suggest", root, "--top", "0"],
    ] {
        let output = run(&args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        assert!(!output.stderr.is_empty());
    }
    let missing = temp.path().join("missing");
    let db = temp.path().join("not-created/history.db");
    let failed = run(&[
        "snapshot",
        missing.to_str().unwrap(),
        "--db",
        db.to_str().unwrap(),
    ]);
    assert_eq!(failed.status.code(), Some(1));
    assert!(
        !db.exists(),
        "invalid snapshot root must not create history DB"
    );
    let history = json(&run(&[
        "history",
        root,
        "--json",
        "--db",
        db.to_str().unwrap(),
    ]));
    assert_eq!(history["snapshots"].as_array().unwrap().len(), 0);
    assert!(!db.exists(), "read-only history must not create history DB");
    let growth = run(&["growth", root, "--db", db.to_str().unwrap()]);
    assert_eq!(growth.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&growth.stderr).contains("snapshot"));
    assert!(!db.exists());
    let invalid_db = temp.path().join("invalid.db");
    fs::write(&invalid_db, b"not sqlite").unwrap();
    let invalid_history = run(&[
        "history",
        root,
        "--db",
        invalid_db.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(invalid_history.status.code(), Some(1));
    assert!(invalid_history.stdout.is_empty());
    assert_eq!(fs::read(&invalid_db).unwrap(), b"not sqlite");
}

#[test]
fn scan_snapshot_history_growth_advice_and_no_history() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("root");
    fs::create_dir(&root).unwrap();
    let db = temp.path().join("history.db");
    let log = root.join("server.log");
    let gone = root.join("gone.bin");
    let stable = root.join("stable.bin");
    fs::write(&log, vec![b'L'; 4096]).unwrap();
    fs::write(&gone, vec![b'G'; 4096]).unwrap();
    fs::write(&stable, vec![b'S'; 4096]).unwrap();
    let root_s = root.to_str().unwrap();
    let db_s = db.to_str().unwrap();
    let initial_scan = json(&run(&["scan", root_s, "--json"]));
    let first = json(&run(&["snapshot", root_s, "--db", db_s, "--json"]));
    assert_eq!(
        initial_scan["allocated_bytes"],
        first["snapshot"]["total_allocated_bytes"]
    );
    assert_eq!(
        initial_scan["apparent_bytes"],
        first["snapshot"]["total_apparent_bytes"]
    );
    assert_eq!(initial_scan["file_count"], first["snapshot"]["file_count"]);
    assert_eq!(
        initial_scan["directory_count"],
        first["snapshot"]["directory_count"]
    );
    let id1 = first["snapshot"]["id"].as_i64().unwrap();
    OpenOptions::new()
        .append(true)
        .open(&log)
        .unwrap()
        .write_all(&vec![b'M'; 8192])
        .unwrap();
    fs::remove_file(gone).unwrap();
    fs::write(root.join("new.bin"), vec![b'N'; 4096]).unwrap();
    // The timestamp is UTC milliseconds; let the first snapshot's clock tick.
    std::thread::sleep(std::time::Duration::from_millis(5));
    let second = json(&run(&["snapshot", root_s, "--db", db_s, "--json"]));
    let id2 = second["snapshot"]["id"].as_i64().unwrap();
    let history = json(&run(&["history", root_s, "--db", db_s, "--json"]));
    assert_eq!(history["snapshots"].as_array().unwrap().len(), 2);
    assert_eq!(history["snapshots"][0]["id"], id2);
    assert_eq!(history["snapshots"][1]["id"], id1);
    let growth = json(&run(&[
        "growth",
        root_s,
        "--db",
        db_s,
        "--json",
        "--min-rate",
        "0B/h",
        "--top",
        "20",
    ]));
    assert!(growth["elapsed_ms"].as_i64().unwrap() > 0);
    assert_eq!(growth["total_allocated_change_bytes"], 8192);
    let files = growth["files"].as_array().unwrap();
    for (name, expected) in [
        ("server.log", "growing"),
        ("new.bin", "new"),
        ("gone.bin", "missing"),
        ("stable.bin", "unchanged"),
    ] {
        let entry = files
            .iter()
            .find(|f| f["path"].as_str().unwrap().ends_with(name))
            .unwrap();
        assert_eq!(entry["kind"], expected);
    }
    let log_change = files
        .iter()
        .find(|f| f["path"].as_str().unwrap().ends_with("server.log"))
        .unwrap();
    assert_eq!(log_change["allocated_growth_bytes"], 8192);
    assert!(log_change["growth_rate_bytes_per_hour"].as_f64().unwrap() > 0.0);
    let before = fs::metadata(&log).unwrap().modified().unwrap();
    let advice = json(&run(&[
        "suggest",
        root_s,
        "--db",
        db_s,
        "--min-size",
        "0",
        "--json",
        "--top",
        "100",
    ]));
    assert_eq!(advice["history_from_id"], id1);
    assert_eq!(advice["history_to_id"], id2);
    let candidate = advice["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["path"].as_str().unwrap().ends_with("server.log"))
        .unwrap();
    assert_eq!(candidate["risk"], "high");
    assert_eq!(candidate["growth"]["allocated_growth_bytes"], 8192);
    assert!(candidate["score"].as_u64().unwrap() <= 25);
    assert_eq!(before, fs::metadata(&log).unwrap().modified().unwrap());
    let no_db = temp.path().join("absent.db");
    let missing_history = json(&run(&[
        "suggest",
        root_s,
        "--db",
        no_db.to_str().unwrap(),
        "--min-size",
        "0",
        "--json",
    ]));
    assert!(!no_db.exists());
    assert!(missing_history["history_to_id"].is_null());
    assert!(
        missing_history["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s.as_str().unwrap().contains("No history"))
    );
}

#[test]
fn open_deleted_and_advice_do_not_mix_directory_totals() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("root");
    fs::create_dir(&root).unwrap();
    let path = root.join("held.log");
    fs::write(&path, vec![b'H'; 8192]).unwrap();
    let held = File::open(&path).unwrap();
    let fd = held.as_raw_fd();
    let inode = held.metadata().unwrap();
    fs::remove_file(&path).unwrap();
    let pid = std::process::id().to_string();
    let json_output = json(&run(&["open-deleted", "--pid", &pid, "--json"]));
    let found = json_output["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["inode"] == inode.ino() && f["device_id"] == inode.dev())
        .unwrap();
    assert!(
        found["references"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["pid"] == pid.parse::<u32>().unwrap() && r["fd"] == fd)
    );
    let root_s = root.to_str().unwrap();
    let db = temp.path().join("absent.db");
    let advice = json(&run(&[
        "suggest",
        root_s,
        "--db",
        db.to_str().unwrap(),
        "--min-size",
        "0",
        "--top",
        "10000",
        "--json",
    ]));
    assert_eq!(advice["allocated_bytes"], 0);
    let retained = advice["deleted_open"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["inode"] == inode.ino() && f["device_id"] == inode.dev())
        .unwrap();
    assert_eq!(retained["scope"], "system_wide_unattributed");
    assert_eq!(retained["allocated_bytes"], inode.blocks() * 512);
    drop(held);
    let later = json(&run(&["open-deleted", "--pid", &pid, "--json"]));
    assert!(
        !later["files"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["inode"] == inode.ino() && f["device_id"] == inode.dev())
    );
    assert!(!db.exists());
}

#[test]
fn read_only_history_and_broken_pipe_diagnostics() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("root");
    fs::create_dir(&root).unwrap();
    let db = temp.path().join("history.db");
    let root_s = root.to_str().unwrap();
    let db_s = db.to_str().unwrap();
    json(&run(&["snapshot", root_s, "--db", db_s, "--json"]));
    std::thread::sleep(std::time::Duration::from_millis(5));
    json(&run(&["snapshot", root_s, "--db", db_s, "--json"]));
    let original = fs::metadata(&db).unwrap();
    fs::set_permissions(&db, fs::Permissions::from_mode(0o400)).unwrap();
    json(&run(&["history", root_s, "--db", db_s, "--json"]));
    json(&run(&["growth", root_s, "--db", db_s, "--json"]));
    json(&run(&["suggest", root_s, "--db", db_s, "--json"]));
    let after = fs::metadata(&db).unwrap();
    assert_eq!(original.len(), after.len());
    assert_eq!(original.modified().unwrap(), after.modified().unwrap());
    assert_eq!(after.permissions().mode() & 0o777, 0o400);
    for args in [
        vec!["scan", root_s],
        vec!["scan", root_s, "--json"],
        vec!["suggest", root_s, "--db", db_s],
    ] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_detective"))
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        drop(child.stdout.take());
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("panicked"));
    }
}

#[test]
fn incomplete_scans_keep_usable_json_and_exit_success() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("root");
    let private = root.join("private");
    fs::create_dir_all(&private).unwrap();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o000)).unwrap();
    // Root/CAP_DAC_OVERRIDE can still read 000 directories; don't fake a failure.
    let restricted = fs::read_dir(&private).is_err();
    let path = root.to_str().unwrap();
    let db = temp.path().join("history.db");
    let scan_output = run(&["scan", path, "--json"]);
    let scan_result = json(&scan_output);
    let snapshot_output = run(&["snapshot", path, "--db", db.to_str().unwrap(), "--json"]);
    let snapshot_result = json(&snapshot_output);
    let advice_output = run(&["suggest", path, "--db", db.to_str().unwrap(), "--json"]);
    let advice_result = json(&advice_output);
    if restricted {
        assert!(!scan_result["errors"].as_array().unwrap().is_empty());
        assert_eq!(snapshot_result["snapshot"]["complete"], false);
        assert_eq!(advice_result["scan_complete"], false);
        assert!(String::from_utf8_lossy(&scan_output.stderr).contains("warning"));
        assert!(String::from_utf8_lossy(&snapshot_output.stderr).contains("warning"));
        assert!(String::from_utf8_lossy(&advice_output.stderr).contains("warning"));
    }
    fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn live_sqlite_wal_sidecars_are_excluded_without_advisor_writes() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("root");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("user.zip"), vec![7; 4096]).unwrap();
    let db = root.join("history.db");
    let path = root.to_str().unwrap();
    let db_path = db.to_str().unwrap();
    json(&run(&["snapshot", path, "--db", db_path, "--json"]));
    let writer = rusqlite::Connection::open(&db).unwrap();
    let mode: String = writer
        .query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))
        .unwrap();
    assert_eq!(mode, "wal");
    writer
        .execute("UPDATE snapshots SET file_count=file_count", [])
        .unwrap();
    assert!(db.with_file_name("history.db-wal").exists());
    assert!(db.with_file_name("history.db-shm").exists());
    let db_before = fs::metadata(&db).unwrap().modified().unwrap();
    let advice = json(&run(&[
        "suggest",
        path,
        "--db",
        db_path,
        "--min-size",
        "0",
        "--json",
    ]));
    assert_eq!(advice["file_count"], 1);
    assert_eq!(advice["candidate_count"], 1);
    assert_eq!(fs::metadata(&db).unwrap().modified().unwrap(), db_before);
    let recorded = json(&run(&["history", path, "--db", db_path, "--json"]));
    assert_eq!(recorded["snapshots"].as_array().unwrap().len(), 1);
    drop(writer);
}
