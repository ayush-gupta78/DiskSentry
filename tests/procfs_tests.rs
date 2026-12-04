use disk_space_detective::procfs::inspect;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};

fn unique(
    report: &disk_space_detective::procfs::DeletedReport,
    inode: u64,
) -> &disk_space_detective::procfs::DeletedFile {
    report
        .files
        .iter()
        .find(|file| file.inode == inode)
        .unwrap()
}

#[test]
fn deleted_held_open_duplicate_descriptors_and_close() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("log (deleted)");
    fs::write(&path, vec![7u8; 8192]).unwrap();
    let file = File::open(&path).unwrap();
    let metadata = file.metadata().unwrap();
    let copy = File::open(format!("/proc/self/fd/{}", file.as_raw_fd())).unwrap();
    fs::remove_file(&path).unwrap();
    let pid = std::process::id();
    let report = inspect(Some(pid)).unwrap();
    let found = unique(&report, metadata.ino());
    assert_eq!(found.device_id, metadata.dev());
    assert_eq!(found.link_count, 0);
    assert_eq!(found.apparent_bytes, 8192);
    assert_eq!(found.allocated_bytes, metadata.blocks() * 512);
    assert_eq!(found.references.len(), 2);
    assert!(found.references.iter().all(|reference| {
        reference.pid == pid
            && reference
                .last_known_path
                .as_deref()
                .unwrap()
                .to_string_lossy()
                .contains("log (deleted)")
    }));
    assert_eq!(report.total_allocated_bytes, found.allocated_bytes);
    let serialized: serde_json::Value = serde_json::to_value(&report).unwrap();
    assert_eq!(
        serialized["files"][0]["references"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    drop(file);
    assert!(
        inspect(Some(pid))
            .unwrap()
            .files
            .iter()
            .any(|f| f.inode == metadata.ino())
    );
    drop(copy);
    assert!(
        !inspect(Some(pid))
            .unwrap()
            .files
            .iter()
            .any(|f| f.inode == metadata.ino())
    );
}

#[test]
fn linked_and_non_regular_descriptors_are_excluded() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("still linked (deleted)");
    let file = File::create(&path).unwrap();
    let (socket, _peer) = UnixStream::pair().unwrap();
    let report = inspect(Some(std::process::id())).unwrap();
    assert!(!report.files.iter().any(|f| {
        f.inode == file.metadata().unwrap().ino()
            || f.inode
                == fs::metadata(format!("/proc/self/fd/{}", socket.as_raw_fd()))
                    .unwrap()
                    .ino()
    }));
}

#[test]
fn dev_shm_unlinked_objects_are_not_reported() {
    if !Path::new("/dev/shm").is_dir() {
        return;
    }
    let temp = tempfile::Builder::new().tempfile_in("/dev/shm");
    let Ok(file) = temp else { return };
    let held = File::open(file.path()).unwrap();
    let inode = held.metadata().unwrap().ino();
    drop(file);
    assert!(
        !inspect(Some(std::process::id()))
            .unwrap()
            .files
            .iter()
            .any(|f| f.inode == inode)
    );
}

struct Guard(Child);
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn holder(path: &Path) -> Guard {
    let mut child = Command::new("sh")
        .args(["-c", "exec 3<\"$1\"; printf 'ready\\n'; read line", "sh"])
        .arg(path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut ready = String::new();
    BufReader::new(child.stdout.as_mut().unwrap())
        .read_line(&mut ready)
        .unwrap();
    assert_eq!(ready, "ready\n");
    Guard(child)
}

#[test]
fn shared_inode_across_processes_and_cli_json() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("shared data");
    fs::write(&path, vec![1u8; 4096]).unwrap();
    let inode = fs::metadata(&path).unwrap().ino();
    let mut first = holder(&path);
    let mut second = holder(&path);
    fs::remove_file(&path).unwrap();
    let report = inspect(None).unwrap();
    let found = unique(&report, inode);
    assert!(
        found
            .references
            .iter()
            .any(|reference| reference.pid == first.0.id())
    );
    assert!(
        found
            .references
            .iter()
            .any(|reference| reference.pid == second.0.id())
    );
    assert_eq!(found.references.len(), 2);
    assert!(report.unique_file_count >= 1);
    assert!(report.descriptor_reference_count >= 2);
    assert!(report.process_count >= 2);
    assert!(report.total_allocated_bytes >= found.allocated_bytes);
    assert_eq!(
        report
            .files
            .iter()
            .filter(|file| (file.device_id, file.inode) == (found.device_id, found.inode))
            .count(),
        1
    );
    let bin = env!("CARGO_BIN_EXE_detective");
    let output = Command::new(bin)
        .args(["open-deleted", "--pid", &first.0.id().to_string(), "--json"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["unique_file_count"], 1);
    assert_eq!(json["files"][0]["references"][0]["pid"], first.0.id());
    assert_eq!(json["total_allocated_bytes"], found.allocated_bytes);
    let filtered = Command::new(bin)
        .args([
            "open-deleted",
            "--pid",
            &first.0.id().to_string(),
            "--json",
            "--top",
            "1",
            "--min-size",
            "1GiB",
        ])
        .output()
        .unwrap();
    assert!(filtered.status.success());
    let filtered: serde_json::Value = serde_json::from_slice(&filtered.stdout).unwrap();
    assert_eq!(filtered["files"].as_array().unwrap().len(), 0);
    assert_eq!(filtered["unique_file_count"], 1);
    assert_eq!(filtered["total_allocated_bytes"], found.allocated_bytes);
    first.0.stdin.take().unwrap().write_all(b"done\n").unwrap();
    second.0.stdin.take().unwrap().write_all(b"done\n").unwrap();
}

#[test]
fn invalid_pid_cli_and_scan_compatibility() {
    assert!(inspect(Some(u32::MAX)).is_err());
    assert!(inspect(Some(0)).is_err());
    let bin = env!("CARGO_BIN_EXE_detective");
    for args in [
        vec!["open-deleted", "--pid", "0"],
        vec!["open-deleted", "--top", "0"],
        vec!["open-deleted", "--min-size", "bad"],
        vec!["open-deleted", "--pid", "4294967295"],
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
    let temp = tempfile::tempdir().unwrap();
    fs::write(temp.path().join("old feature"), b"abc").unwrap();
    let scan = Command::new(bin)
        .arg("scan")
        .arg(temp.path())
        .arg("--json")
        .output()
        .unwrap();
    assert!(scan.status.success());
    let json: serde_json::Value = serde_json::from_slice(&scan.stdout).unwrap();
    assert_eq!(json["file_count"], 1);
    assert_eq!(json["apparent_bytes"], 3);
}
