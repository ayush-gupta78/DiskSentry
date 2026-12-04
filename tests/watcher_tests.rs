use disk_space_detective::watcher::{Coverage, Monitor, Record, WatchOptions};
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

type Session = (
    mpsc::Receiver<Record>,
    Arc<AtomicBool>,
    thread::JoinHandle<std::io::Result<()>>,
);

fn launch(root: &Path, mut options: WatchOptions) -> Session {
    options.duration_secs = Some(4); // hard upper bound even when an assertion fails
    let mut monitor = Monitor::start(root, options).unwrap();
    let (tx, rx) = mpsc::channel();
    let stop = Arc::new(AtomicBool::new(false));
    let cancellation = Arc::clone(&stop);
    let worker = thread::spawn(move || {
        monitor.run(
            |record| tx.send(record.clone()).map_err(std::io::Error::other),
            cancellation,
        )
    });
    let started = rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(started.kind, "initialized");
    (rx, stop, worker)
}

fn await_event(rx: &mpsc::Receiver<Record>, kind: &str, path: &Path) -> Record {
    let until = Instant::now() + Duration::from_secs(if kind == "moved_out" { 3 } else { 2 });
    let mut seen = Vec::new();
    loop {
        let remain = until.saturating_duration_since(Instant::now());
        let event = rx
            .recv_timeout(remain)
            .unwrap_or_else(|_| panic!("missing {kind} {} after {seen:?}", path.display()));
        if event.kind == kind && event.path.as_deref() == Some(path) {
            return event;
        }
        seen.push((event.kind, event.path));
    }
}

fn assert_no_path_event(rx: &mpsc::Receiver<Record>, path: &Path) {
    let deadline = Instant::now() + Duration::from_millis(150);
    while let Ok(record) = rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        assert_ne!(
            record.path.as_deref(),
            Some(path),
            "unexpected event: {record:?}"
        );
    }
}

fn stop(session: Session) {
    session.1.store(true, Ordering::Relaxed);
    session.2.join().unwrap().unwrap();
}

fn append(path: &Path, size: usize) {
    OpenOptions::new()
        .append(true)
        .open(path)
        .unwrap()
        .write_all(&vec![b'x'; size])
        .unwrap();
}

fn options() -> WatchOptions {
    WatchOptions {
        min_growth: 4096,
        debounce_ms: 20,
        ..WatchOptions::default()
    }
}

#[test]
fn existing_and_new_file_growth_shrink_rename_and_deletion() {
    let tmp = tempfile::tempdir().unwrap();
    let log = tmp.path().join("application.log");
    fs::write(&log, vec![b'x'; 4096]).unwrap();
    let (rx, flag, worker) = launch(tmp.path(), options());
    append(&log, 8192);
    let alert = await_event(&rx, "growth_alert", &log);
    assert_eq!(alert.allocated_growth_bytes, Some(8192));
    assert!(alert.average_rate_bytes_per_hour.is_some());
    assert!(alert.timestamp.contains('T'));
    fs::write(&log, b"small").unwrap();
    let shrink = await_event(&rx, "shrunk", &log);
    assert!(shrink.allocated_growth_bytes.unwrap() < 0);
    let added = tmp.path().join("new.log");
    fs::write(&added, b"").unwrap();
    await_event(&rx, "created", &added);
    append(&added, 8192);
    await_event(&rx, "growth_alert", &added);
    let renamed = tmp.path().join("new.log.1");
    fs::rename(&added, &renamed).unwrap();
    let move_event = await_event(&rx, "renamed", &renamed);
    assert_eq!(move_event.old_path.as_deref(), Some(added.as_path()));
    append(&renamed, 4096);
    await_event(&rx, "growth_alert", &renamed);
    fs::remove_file(&renamed).unwrap();
    await_event(&rx, "deleted", &renamed);
    flag.store(true, Ordering::Relaxed);
    worker.join().unwrap().unwrap();
}

#[test]
fn directories_new_moved_in_and_renamed_subtrees_remain_covered() {
    let tmp = tempfile::tempdir().unwrap();
    let existing = tmp.path().join("existing");
    fs::create_dir(&existing).unwrap();
    let session = launch(tmp.path(), options());
    let inside = existing.join("inside.txt");
    fs::write(&inside, b"x").unwrap();
    await_event(&session.0, "created", &inside);
    let fresh = tmp.path().join("fresh");
    fs::create_dir(&fresh).unwrap();
    await_event(&session.0, "created", &fresh);
    let child = fresh.join("child");
    fs::create_dir(&child).unwrap();
    await_event(&session.0, "created", &child);
    let moved = tmp.path().join("moved");
    fs::rename(&fresh, &moved).unwrap();
    let ren = await_event(&session.0, "renamed", &moved);
    assert_eq!(ren.old_path.as_deref(), Some(fresh.as_path()));
    let new_nested = moved.join("child").join("after.txt");
    fs::write(&new_nested, b"x").unwrap();
    await_event(&session.0, "created", &new_nested);
    let outer = tempfile::tempdir().unwrap();
    let imported = outer.path().join("imported");
    fs::create_dir(&imported).unwrap();
    fs::create_dir(imported.join("deep")).unwrap();
    fs::rename(&imported, tmp.path().join("imported")).unwrap();
    await_event(&session.0, "moved_in", &tmp.path().join("imported"));
    let file = tmp.path().join("imported/deep/new.txt");
    fs::write(&file, b"x").unwrap();
    await_event(&session.0, "created", &file);
    stop(session);
}

#[test]
fn moved_out_subtree_is_removed_and_no_recursive_does_not_watch_children() {
    let tmp = tempfile::tempdir().unwrap();
    let child = tmp.path().join("child");
    fs::create_dir(&child).unwrap();
    let session = launch(tmp.path(), options());
    let elsewhere = tempfile::tempdir().unwrap();
    let destination = elsewhere.path().join("child");
    fs::rename(&child, &destination).unwrap();
    await_event(&session.0, "moved_out", &child);
    fs::write(destination.join("outside"), b"x").unwrap();
    // No directory events from a moved-out watch can be reported under old paths.
    assert_no_path_event(&session.0, &child);
    stop(session);

    let inner = tmp.path().join("nested");
    fs::create_dir(&inner).unwrap();
    let limited = launch(
        tmp.path(),
        WatchOptions {
            recursive: false,
            ..options()
        },
    );
    let not_observed = inner.join("not-observed");
    fs::write(&not_observed, b"x").unwrap();
    assert_no_path_event(&limited.0, &not_observed);
    let direct = tmp.path().join("direct");
    fs::write(&direct, b"x").unwrap();
    await_event(&limited.0, "created", &direct);
    stop(limited);
}

#[test]
fn logs_only_filters_alerts_but_not_modifications_and_hardlinks_share_baselines() {
    let tmp = tempfile::tempdir().unwrap();
    let log = tmp.path().join("syslog");
    let ordinary = tmp.path().join("binary.dat");
    let alias = tmp.path().join("syslog-hardlink");
    fs::write(&log, vec![0; 4096]).unwrap();
    fs::hard_link(&log, &alias).unwrap();
    fs::write(&ordinary, vec![0; 4096]).unwrap();
    let session = launch(
        tmp.path(),
        WatchOptions {
            logs_only: true,
            ..options()
        },
    );
    append(&ordinary, 8192);
    await_event(&session.0, "modified", &ordinary);
    append(&log, 8192);
    let alert = await_event(&session.0, "growth_alert", &log);
    assert_eq!(alert.device_id, Some(fs::metadata(&alias).unwrap().dev()));
    assert_eq!(alert.inode, Some(fs::metadata(&alias).unwrap().ino()));
    assert!(
        session
            .0
            .try_iter()
            .all(|event| event.kind != "growth_alert"
                || event.path.as_deref() != Some(ordinary.as_path()))
    );
    stop(session);
}

#[test]
fn injected_overflow_rebuilds_registry_baseline_and_fails_when_root_disappears() {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir(tmp.path().join("nested")).unwrap();
    let mut monitor = Monitor::start(tmp.path(), options()).unwrap();
    assert_eq!(monitor.watch_count(), 2);
    let new = tmp.path().join("nested/added");
    fs::write(&new, b"hello").unwrap();
    let recovery = monitor.inject_overflow();
    assert!(
        recovery
            .iter()
            .any(|r| r.kind == "queue_overflow" && !r.coverage_complete)
    );
    assert!(
        recovery
            .iter()
            .any(|r| r.kind == "recovering" && r.coverage == Coverage::Recovering)
    );
    assert!(recovery.iter().any(|r| r.kind == "recovered"));
    assert_eq!(monitor.watch_count(), 2);
    assert_eq!(monitor.coverage(), Coverage::Active);
    let serialized = serde_json::to_value(&recovery[1]).unwrap();
    assert_eq!(serialized["type"], "queue_overflow");
    assert!(serialized["timestamp"].as_str().unwrap().ends_with('Z'));
    drop(monitor);
    let gone = tempfile::tempdir().unwrap();
    let mut invalid = Monitor::start(gone.path(), options()).unwrap();
    fs::remove_dir(gone.path()).unwrap();
    let failed = invalid.inject_overflow();
    assert!(
        failed
            .iter()
            .any(|r| r.kind == "recovery_failed" && !r.coverage_complete)
    );
}

#[test]
fn roots_symlinks_non_utf8_and_boundary_policy() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("file");
    fs::write(&file, b"x").unwrap();
    assert!(Monitor::start(&file, options()).is_err());
    assert!(Monitor::start(&tmp.path().join("missing"), options()).is_err());
    let link = tmp.path().join("link");
    symlink(tmp.path(), &link).unwrap();
    assert!(Monitor::start(&link, options()).is_err());
    let foreign = tmp.path().join("foreign");
    symlink("/dev/shm", &foreign).unwrap();
    let mut monitor = Monitor::start(
        tmp.path(),
        WatchOptions {
            one_file_system: true,
            ..options()
        },
    )
    .unwrap();
    assert_eq!(monitor.watch_count(), 1); // neither symlink traversed
    let _ = monitor.take_startup();
    drop(monitor);
    let name = OsString::from_vec(b"non-utf8-\xff".to_vec());
    let path = tmp.path().join(name);
    let session = launch(tmp.path(), options());
    fs::write(&path, b"x").unwrap();
    let event = await_event(&session.0, "created", &path);
    assert_eq!(event.path.unwrap(), path);
    let json = serde_json::to_string(&event.kind).unwrap();
    assert_eq!(json, "\"created\"");
    stop(session);
}

#[test]
fn cli_jsonl_bounded_and_usage_validation_and_broken_pipe() {
    let tmp = tempfile::tempdir().unwrap();
    let bin = env!("CARGO_BIN_EXE_detective");
    for args in [
        vec!["watch", "--duration-secs", "0"],
        vec!["watch", "--duration-secs", "9999999"],
        vec!["watch", "--debounce-ms", "9999999"],
        vec!["watch", "--min-growth", "-1"],
    ] {
        let failed = Command::new(bin)
            .args(&args)
            .arg(tmp.path())
            .output()
            .unwrap();
        assert_eq!(failed.status.code(), Some(2), "{args:?}: {failed:?}");
    }
    let output = Command::new(bin)
        .args(["watch", "--jsonl", "--duration-secs", "1"])
        .arg(tmp.path())
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let rows: Vec<serde_json::Value> = stdout
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(rows.iter().any(|r| r["type"] == "initialized"));
    assert_eq!(rows.last().unwrap()["type"], "stopped");
    assert!(
        !String::from_utf8(output.stderr)
            .unwrap()
            .contains("panicked")
    );
    let mut child = Command::new(bin)
        .args(["watch", "--jsonl", "--duration-secs", "2"])
        .arg(tmp.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    assert!(child.wait().unwrap().success());
}

#[test]
fn root_removal_stops_and_sigint_exits_cleanly() {
    let vanished = tempfile::tempdir().unwrap();
    let session = launch(vanished.path(), options());
    fs::remove_dir(vanished.path()).unwrap();
    let exit = session.2.join().unwrap();
    assert!(exit.is_err());
    let bin = env!("CARGO_BIN_EXE_detective");
    let root = tempfile::tempdir().unwrap();
    let mut child = Command::new(bin)
        .arg("watch")
        .arg(root.path())
        .arg("--jsonl")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut first = String::new();
    reader.read_line(&mut first).unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&first).unwrap()["type"],
        "initialized"
    );
    let status = Command::new("kill")
        .arg("-INT")
        .arg(child.id().to_string())
        .status()
        .unwrap();
    assert!(status.success());
    assert!(child.wait().unwrap().success());
}

#[test]
fn rapid_writes_coalesce_and_no_unchanged_repeat_alert() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("rapid.log");
    fs::write(&path, vec![0; 4096]).unwrap();
    let session = launch(
        tmp.path(),
        WatchOptions {
            debounce_ms: 100,
            ..options()
        },
    );
    for _ in 0..20 {
        append(&path, 512);
    }
    let alert = await_event(&session.0, "growth_alert", &path);
    assert_eq!(alert.allocated_growth_bytes, Some(12288)); // ext4/overlay allocation may round up
    let repeats = session
        .0
        .try_iter()
        .filter(|r| r.kind == "growth_alert" && r.path.as_deref() == Some(path.as_path()))
        .count();
    assert_eq!(repeats, 0);
    stop(session);
}

#[test]
fn replacing_file_and_directory_does_not_inherit_stale_identity() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("source.log");
    let target = tmp.path().join("target.log");
    fs::write(&source, vec![1; 4096]).unwrap();
    fs::write(&target, vec![2; 4096]).unwrap();
    let old_target_inode = fs::metadata(&target).unwrap().ino();
    let session = launch(tmp.path(), options());
    fs::rename(&source, &target).unwrap();
    await_event(&session.0, "renamed", &target);
    assert_ne!(fs::metadata(&target).unwrap().ino(), old_target_inode);
    append(&target, 8192);
    let alert = await_event(&session.0, "growth_alert", &target);
    assert_eq!(alert.allocated_growth_bytes, Some(8192));

    let source_dir = tmp.path().join("source_dir");
    let target_dir = tmp.path().join("target_dir");
    fs::create_dir(&source_dir).unwrap();
    fs::create_dir(&target_dir).unwrap();
    // A metadata-refresh and a watch may still be queued for the replaced target.
    fs::rename(&source_dir, &target_dir).unwrap();
    await_event(&session.0, "renamed", &target_dir);
    let child = target_dir.join("live");
    fs::write(&child, b"hi").unwrap();
    await_event(&session.0, "created", &child);
    fs::remove_file(&child).unwrap();
    await_event(&session.0, "deleted", &child);
    fs::remove_dir(&target_dir).unwrap();
    await_event(&session.0, "deleted", &target_dir);
    stop(session);
}

#[test]
fn symlink_cycles_do_not_register_watches() {
    let tmp = tempfile::tempdir().unwrap();
    let child = tmp.path().join("child");
    fs::create_dir(&child).unwrap();
    symlink(tmp.path(), child.join("loop")).unwrap();
    let monitor = Monitor::start(tmp.path(), options()).unwrap();
    assert_eq!(monitor.watch_count(), 2);
    let session = launch(tmp.path(), options());
    let loop2 = tmp.path().join("loop2");
    symlink(&child, &loop2).unwrap();
    await_event(&session.0, "created", &loop2);
    let expected = child.join("file");
    fs::write(&expected, b"data").unwrap();
    await_event(&session.0, "created", &expected);
    assert_eq!(monitor.watch_count(), 2);
    stop(session);
}

#[test]
fn unreadable_subdirectory_reports_incomplete_coverage_when_reproducible() {
    let tmp = tempfile::tempdir().unwrap();
    let restricted = tmp.path().join("restricted");
    fs::create_dir(&restricted).unwrap();
    fs::set_permissions(&restricted, fs::Permissions::from_mode(0o0)).unwrap();
    if fs::read_dir(&restricted).is_err() {
        let mut monitor = Monitor::start(tmp.path(), options()).unwrap();
        assert_eq!(monitor.coverage(), Coverage::Degraded);
        assert!(monitor.take_startup().iter().any(|record| {
            record.kind == "coverage_warning"
                && record
                    .message
                    .as_deref()
                    .is_some_and(|msg| msg.contains("restricted"))
        }));
    } else {
        eprintln!("permission restriction cannot be reproduced as this user; assertion skipped");
    }
    fs::set_permissions(&restricted, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn reused_moved_out_directory_path_still_receives_new_events() {
    let tmp = tempfile::tempdir().unwrap();
    let old_path = tmp.path().join("a");
    fs::create_dir(&old_path).unwrap();
    let outside = tempfile::tempdir().unwrap();
    let session = launch(tmp.path(), options());
    fs::rename(&old_path, outside.path().join("departed")).unwrap();
    fs::create_dir(&old_path).unwrap();
    await_event(&session.0, "created", &old_path);
    let new_file = old_path.join("new");
    fs::write(&new_file, b"data").unwrap();
    await_event(&session.0, "created", &new_file);
    let outside_file = outside.path().join("departed/outside");
    fs::write(&outside_file, b"data").unwrap();
    assert_no_path_event(&session.0, &outside_file);
    stop(session);
}

#[test]
fn hardlink_unlink_redirects_pending_growth_to_surviving_name() {
    let tmp = tempfile::tempdir().unwrap();
    let a = tmp.path().join("a.log");
    let b = tmp.path().join("b.log");
    fs::write(&a, vec![0; 4096]).unwrap();
    fs::hard_link(&a, &b).unwrap();
    let session = launch(
        tmp.path(),
        WatchOptions {
            debounce_ms: 200,
            ..options()
        },
    );
    append(&b, 8192);
    fs::remove_file(&b).unwrap();
    await_event(&session.0, "deleted", &b);
    let alert = await_event(&session.0, "growth_alert", &a);
    assert_eq!(alert.allocated_growth_bytes, Some(8192));
    stop(session);
}

#[test]
fn reused_moved_out_file_path_gets_a_fresh_baseline() {
    let tmp = tempfile::tempdir().unwrap();
    let old = tmp.path().join("a.log");
    fs::write(&old, vec![0; 4096]).unwrap();
    let outside = tempfile::tempdir().unwrap();
    let session = launch(tmp.path(), options());
    fs::rename(&old, outside.path().join("departed.log")).unwrap();
    fs::write(&old, b"").unwrap();
    await_event(&session.0, "created", &old);
    append(&old, 8192);
    let alert = await_event(&session.0, "growth_alert", &old);
    assert_eq!(alert.allocated_growth_bytes, Some(8192));
    stop(session);
}
