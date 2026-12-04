use super::types::{DeletedFile, DeletedReport, DescriptorReference};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

fn pid_from(name: &OsStr) -> Option<u32> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(bytes).ok()?.parse().ok()
}

fn anonymous(target: &Path) -> bool {
    let name = target.as_os_str().as_bytes();
    // Names alone never establish deletion, but these well-known virtual
    // objects should not be advertised as reclaimable on-disk files.
    name.starts_with(b"/memfd:")
        || name.starts_with(b"memfd:")
        || name.starts_with(b"/dev/shm/")
        || name.starts_with(b"/SYSV")
        || name.starts_with(b"/dev/zero")
}

fn raced(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound || error.raw_os_error() == Some(3) // ESRCH
}

fn inspect_process(
    pid: u32,
    report: &mut DeletedReport,
    files: &mut BTreeMap<(u64, u64), DeletedFile>,
) {
    let base = Path::new("/proc").join(pid.to_string());
    let fd_dir = base.join("fd");
    let entries = match fs::read_dir(&fd_dir) {
        Ok(entries) => entries,
        Err(err) => {
            if raced(&err) {
                report.raced_process_count = report.raced_process_count.saturating_add(1);
            } else {
                report.skipped_process_count = report.skipped_process_count.saturating_add(1);
                report.errors.push(format!("{}: {err}", fd_dir.display()));
            }
            return;
        }
    };
    let name = match fs::read_to_string(base.join("comm")) {
        Ok(name) => name.trim_end_matches('\n').to_string(),
        Err(err) => {
            if !raced(&err) {
                report.errors.push(format!("/proc/{pid}/comm: {err}"));
            }
            "<unknown>".to_string()
        }
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) => {
                report.skipped_descriptor_count = report.skipped_descriptor_count.saturating_add(1);
                report.errors.push(format!("{}: {err}", fd_dir.display()));
                continue;
            }
        };
        let Some(fd) = pid_from(&entry.file_name()) else {
            continue;
        };
        let path = entry.path();
        let target = match fs::read_link(&path) {
            Ok(target) => target,
            Err(err) => {
                descriptor_error(report, &path, err);
                continue;
            }
        };
        if anonymous(&target) {
            continue;
        }
        let metadata = match fs::metadata(&path) {
            Ok(metadata) => metadata,
            Err(err) => {
                descriptor_error(report, &path, err);
                continue;
            }
        };
        if !metadata.is_file() || metadata.nlink() != 0 {
            continue;
        }
        let id = (metadata.dev(), metadata.ino());
        let file = files.entry(id).or_insert_with(|| DeletedFile {
            device_id: id.0,
            inode: id.1,
            link_count: metadata.nlink(),
            apparent_bytes: metadata.len(),
            allocated_bytes: metadata.blocks().saturating_mul(512),
            references: Vec::new(),
        });
        // A growing inode may be observed at different sizes during the scan.
        file.apparent_bytes = file.apparent_bytes.max(metadata.len());
        file.allocated_bytes = file
            .allocated_bytes
            .max(metadata.blocks().saturating_mul(512));
        file.references.push(DescriptorReference {
            pid,
            process_name: name.clone(),
            fd,
            last_known_path: Some(target),
        });
    }
}

fn descriptor_error(report: &mut DeletedReport, path: &Path, err: io::Error) {
    if raced(&err) {
        report.raced_descriptor_count = report.raced_descriptor_count.saturating_add(1);
    } else {
        report.skipped_descriptor_count = report.skipped_descriptor_count.saturating_add(1);
        report.errors.push(format!("{}: {err}", path.display()));
    }
}

/// Inspect accessible /proc descriptors. A specific nonexistent PID is an
/// error; inaccessible processes in a system scan are counted and skipped.
/// The result retains all references even when multiple FDs share an inode.
pub fn inspect(pid: Option<u32>) -> io::Result<DeletedReport> {
    let mut report = DeletedReport::empty();
    let pids = if let Some(pid) = pid {
        if pid == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "PID must be positive",
            ));
        }
        // Distinguish an invalid PID from an inaccessible one before scanning.
        fs::metadata(Path::new("/proc").join(pid.to_string()))?;
        vec![pid]
    } else {
        let mut pids = Vec::new();
        for entry in fs::read_dir("/proc")? {
            match entry {
                Ok(entry) => {
                    if let Some(pid) = pid_from(&entry.file_name()) {
                        pids.push(pid);
                    }
                }
                Err(err) => report.errors.push(format!("/proc: {err}")),
            }
        }
        pids.sort_unstable();
        pids
    };
    let mut files = BTreeMap::new();
    for pid in pids {
        inspect_process(pid, &mut report, &mut files);
    }
    let mut owners = BTreeSet::new();
    for mut file in files.into_values() {
        file.references
            .sort_unstable_by_key(|reference| (reference.pid, reference.fd));
        report.total_apparent_bytes = report
            .total_apparent_bytes
            .saturating_add(file.apparent_bytes);
        report.total_allocated_bytes = report
            .total_allocated_bytes
            .saturating_add(file.allocated_bytes);
        report.descriptor_reference_count = report
            .descriptor_reference_count
            .saturating_add(file.references.len());
        owners.extend(file.references.iter().map(|reference| reference.pid));
        report.files.push(file);
    }
    report.files.sort_unstable_by(|a, b| {
        b.allocated_bytes
            .cmp(&a.allocated_bytes)
            .then_with(|| (a.device_id, a.inode).cmp(&(b.device_id, b.inode)))
    });
    report.unique_file_count = report.files.len();
    report.process_count = owners.len();
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::anonymous;
    use std::path::Path;

    #[test]
    fn anonymous_objects_not_confused_with_deleted_suffix() {
        assert!(anonymous(Path::new("/memfd:cache (deleted)")));
        assert!(anonymous(Path::new("/dev/shm/cache (deleted)")));
        assert!(anonymous(Path::new("/SYSV01234567 (deleted)")));
        assert!(!anonymous(Path::new("/tmp/log (deleted)")));
    }
}
