use disk_space_detective::{
    ScanOptions, scan,
    watcher::{Monitor, WatchOptions},
};
use std::fs;
use std::os::unix::fs::symlink;
use std::process::Command;

#[test]
fn scanner_rejects_symlinked_ancestor_and_never_traverses_swapped_child() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("root");
    let outside = temp.path().join("outside");
    fs::create_dir(&root).unwrap();
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("secret"), vec![1; 8192]).unwrap();
    symlink(&outside, root.join("alias")).unwrap();
    assert!(scan(&root.join("alias"), ScanOptions::default()).is_err());
    assert!(scan(&root.join("alias/secret"), ScanOptions::default()).is_err());
    fs::remove_file(root.join("alias")).unwrap();

    let target = root.join("target");
    let parked = temp.path().join("parked");
    fs::create_dir(&target).unwrap();
    let worker = std::thread::spawn(move || {
        for _ in 0..1000 {
            if fs::rename(&target, &parked).is_ok() {
                let _ = symlink(&outside, &target);
                let _ = fs::remove_file(&target);
                let _ = fs::rename(&parked, &target);
            }
        }
    });
    for _ in 0..100 {
        let report = scan(&root, ScanOptions::default()).unwrap();
        assert_eq!(
            report.apparent_bytes, 0,
            "scan followed a substituted symlink"
        );
        assert_eq!(report.file_count, 0);
    }
    worker.join().unwrap();
}

#[test]
fn deep_scan_keeps_descriptor_count_bounded() {
    if Command::new("prlimit").arg("--version").output().is_err() {
        eprintln!("prlimit unavailable; low-fd check skipped");
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let mut path = temp.path().to_path_buf();
    for _ in 0..200 {
        path.push("d");
        fs::create_dir(&path).unwrap();
    }
    fs::write(path.join("payload"), b"x").unwrap();
    let result = Command::new("prlimit")
        .args([
            "--nofile=96:96",
            "--",
            env!("CARGO_BIN_EXE_detective"),
            "scan",
        ])
        .arg(temp.path())
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["file_count"], 1);
    assert_eq!(report["directory_count"], 201);
    assert!(report["errors"].as_array().unwrap().is_empty());
}

#[test]
fn watcher_rejects_symlinked_ancestor_in_root() {
    let temp = tempfile::tempdir().unwrap();
    let real = temp.path().join("real");
    fs::create_dir_all(real.join("child")).unwrap();
    let alias = temp.path().join("alias");
    symlink(&real, &alias).unwrap();
    assert!(Monitor::start(&alias.join("child"), WatchOptions::default()).is_err());
    assert!(Monitor::start(&real.join("child"), WatchOptions::default()).is_ok());
    let db = temp.path().join("must-not-create.db");
    let result = Command::new(env!("CARGO_BIN_EXE_detective"))
        .arg("snapshot")
        .arg(alias.join("child"))
        .arg("--db")
        .arg(&db)
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(!db.exists());
}
