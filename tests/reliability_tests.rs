use disk_space_detective::{ScanOptions, scan, scanner::scan_excluding};
use std::fs;
use std::io::Write;

#[test]
fn iterative_walker_handles_deep_paths_and_wide_directories() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut current = root.to_path_buf();
    for _ in 0..900 {
        current.push("d");
        fs::create_dir(&current).unwrap();
    }
    let deepest = current.join("payload");
    fs::write(&deepest, b"x").unwrap();
    for index in 0..2000 {
        fs::File::create(root.join(format!("entry-{index:04}"))).unwrap();
    }
    let report = scan(root, ScanOptions::default()).unwrap();
    assert_eq!(report.directory_count, 901);
    assert_eq!(report.file_count, 2001);
    assert_eq!(report.apparent_bytes, 1);
    assert_eq!(report.files.len(), 2001);
    assert_eq!(report.directories.len(), 900);
    assert!(report.errors.is_empty());
}

#[test]
fn scan_and_history_identity_vectors_remain_aligned() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fs::create_dir(root.join("a")).unwrap();
    fs::create_dir(root.join("b")).unwrap();
    let original = root.join("a/original");
    fs::write(&original, vec![1; 4096]).unwrap();
    fs::hard_link(&original, root.join("b/alias")).unwrap();
    let plain = scan(root, ScanOptions::default()).unwrap();
    let (detailed, identities) = scan_excluding(root, ScanOptions::default(), &[]).unwrap();
    assert_eq!(plain.allocated_bytes, detailed.allocated_bytes);
    assert_eq!(plain.file_count, detailed.file_count);
    assert_eq!(plain.files.len(), identities.len());
    assert_eq!(detailed.files.len(), identities.len());
    assert_eq!(detailed.files[0].path, original);
    assert_eq!(identities[0].link_count, 2);
    let excluded = [original];
    let (without, ids) = scan_excluding(root, ScanOptions::default(), &excluded).unwrap();
    assert_eq!(without.files.len(), ids.len());
    assert_eq!(without.file_count, 1);
    assert_eq!(without.allocated_bytes, plain.allocated_bytes);
    assert!(scan_excluding(root, ScanOptions::default(), &[root.to_path_buf()]).is_err());
}

#[test]
fn concurrent_file_growth_is_a_best_effort_metadata_observation() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("growing.log");
    fs::File::create(&path).unwrap();
    let writer = std::thread::spawn(move || {
        let mut file = fs::OpenOptions::new().append(true).open(path).unwrap();
        for _ in 0..100 {
            file.write_all(&[42; 4096]).unwrap();
        }
    });
    let report = scan(temp.path(), ScanOptions::default()).unwrap();
    writer.join().unwrap();
    assert_eq!(report.file_count, 1);
    assert_eq!(report.files.len(), 1);
    assert!(report.apparent_bytes <= 409_600);
    assert!(report.errors.is_empty());
}
