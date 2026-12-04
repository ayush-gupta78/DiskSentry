use disk_space_detective::{ScanOptions, scan};
use std::fs::{self, File};
use std::io::{Seek, SeekFrom, Write};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path;
use std::process::Command;

fn run(path: &Path) -> disk_space_detective::ScanReport {
    scan(path, ScanOptions::default()).unwrap()
}

#[test]
fn empty_and_nested_directories() {
    let temp = tempfile::tempdir().unwrap();
    let empty = run(temp.path());
    assert_eq!(
        (
            empty.file_count,
            empty.directory_count,
            empty.apparent_bytes
        ),
        (0, 1, 0)
    );
    let a = temp.path().join("a");
    let b = a.join("b");
    fs::create_dir_all(&b).unwrap();
    fs::write(a.join("small"), b"abc").unwrap();
    fs::write(b.join("large"), b"abcdef").unwrap();
    let report = run(temp.path());
    assert_eq!(
        (
            report.file_count,
            report.directory_count,
            report.apparent_bytes
        ),
        (2, 3, 9)
    );
    assert_eq!(report.files.len(), 2);
    let b_size = report.directories.iter().find(|d| d.path == b).unwrap();
    let a_size = report.directories.iter().find(|d| d.path == a).unwrap();
    assert_eq!((b_size.apparent_bytes, a_size.apparent_bytes), (6, 9));
}

#[test]
fn hard_links_are_charged_once_to_first_directory() {
    let temp = tempfile::tempdir().unwrap();
    let a = temp.path().join("a");
    let b = temp.path().join("b");
    fs::create_dir(&a).unwrap();
    fs::create_dir(&b).unwrap();
    let original = a.join("data");
    fs::write(&original, b"hello").unwrap();
    fs::hard_link(&original, b.join("other")).unwrap();
    let report = run(temp.path());
    assert_eq!(
        (report.file_count, report.apparent_bytes, report.files.len()),
        (2, 5, 1)
    );
    assert_eq!(report.files[0].path, original);
    assert_eq!(
        report
            .directories
            .iter()
            .find(|d| d.path == b)
            .unwrap()
            .apparent_bytes,
        0
    );
}

#[test]
fn symlinks_cycles_spaces_and_non_utf8_paths() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("a space");
    fs::create_dir(&dir).unwrap();
    let odd = dir.join(std::ffi::OsString::from_vec(vec![b'x', 0xff]));
    fs::write(&odd, b"ok").unwrap();
    symlink(temp.path(), dir.join("cycle")).unwrap();
    symlink(&odd, temp.path().join("alias")).unwrap();
    let report = run(temp.path());
    assert_eq!(
        (
            report.file_count,
            report.directory_count,
            report.apparent_bytes
        ),
        (1, 2, 2)
    );
    assert_eq!(report.files[0].path, odd);
    assert!(
        serde_json::to_string(&report)
            .unwrap()
            .contains("apparent_bytes")
    );
}

#[test]
fn sparse_file_counts_blocks_not_holes() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("sparse");
    let mut file = File::create(&path).unwrap();
    file.seek(SeekFrom::Start(32 * 1024 * 1024)).unwrap();
    file.write_all(b"x").unwrap();
    let report = run(temp.path());
    assert_eq!(report.apparent_bytes, 32 * 1024 * 1024 + 1);
    assert_eq!(
        report.allocated_bytes,
        fs::metadata(&path).unwrap().blocks() * 512
    );
    assert!(report.allocated_bytes < report.apparent_bytes);
}

#[test]
fn missing_root_and_removed_child() {
    let temp = tempfile::tempdir().unwrap();
    assert!(scan(&temp.path().join("missing"), ScanOptions::default()).is_err());
    let gone = temp.path().join("gone");
    fs::write(&gone, b"gone").unwrap();
    fs::remove_file(gone).unwrap();
    assert_eq!(run(temp.path()).file_count, 0);
}

#[test]
fn concurrent_removal_does_not_abort_scan() {
    let temp = tempfile::tempdir().unwrap();
    let volatile = temp.path().join("volatile");
    fs::create_dir(&volatile).unwrap();
    for i in 0..500 {
        fs::write(volatile.join(format!("file-{i}")), b"x").unwrap();
    }
    let remover = std::thread::spawn(move || {
        for i in 0..500 {
            let _ = fs::remove_file(volatile.join(format!("file-{i}")));
        }
    });
    let report = run(temp.path());
    remover.join().unwrap();
    assert!(report.file_count <= 500);
}

#[test]
fn permission_failure_if_effective_user_is_restricted() {
    let temp = tempfile::tempdir().unwrap();
    let private = temp.path().join("private");
    fs::create_dir(&private).unwrap();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o000)).unwrap();
    let report = run(temp.path());
    if fs::read_dir(&private).is_err() {
        assert_eq!(report.errors.len(), 1);
    }
    fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn filesystem_boundary_on_dev_mount_when_available() {
    let root = Path::new("/dev");
    let mount = root.join("shm");
    if !mount.exists() || fs::metadata(&mount).unwrap().dev() == fs::metadata(root).unwrap().dev() {
        return;
    }
    let report = scan(
        root,
        ScanOptions {
            one_file_system: true,
        },
    )
    .unwrap();
    assert!(!report.directories.iter().any(|d| d.path == mount));
}

#[test]
fn json_rankings_and_invalid_cli_arguments() {
    let temp = tempfile::tempdir().unwrap();
    let a = temp.path().join("a");
    let b = temp.path().join("b");
    fs::create_dir(&a).unwrap();
    fs::create_dir(&b).unwrap();
    fs::write(a.join("short"), b"a").unwrap();
    fs::write(b.join("long"), b"12345").unwrap();
    let bin = env!("CARGO_BIN_EXE_detective");
    let output = Command::new(bin)
        .args([
            "scan",
            temp.path().to_str().unwrap(),
            "--json",
            "--apparent-size",
            "--top",
            "1",
            "--min-size",
            "2B",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["apparent_bytes"], 6);
    assert_eq!(json["files"].as_array().unwrap().len(), 1);
    assert_eq!(json["files"][0]["path"], b.join("long").to_str().unwrap());
    assert_eq!(json["directories"][0]["path"], b.to_str().unwrap());
    assert!(!output.stderr.is_empty());
    for args in [
        vec!["scan", ".", "--top", "0"],
        vec!["scan", ".", "--min-size", "1XB"],
        vec!["scan"],
    ] {
        assert!(
            !Command::new(bin)
                .args(args)
                .output()
                .unwrap()
                .status
                .success()
        );
    }
}
