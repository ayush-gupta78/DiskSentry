use super::{EntrySize, ScanOptions, ScanReport};
use crate::fs_secure;
use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::fs::{File, Metadata};
use std::io;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

// Keep only a bounded number of ancestor descriptors; reopen deeper frames
// from the anchored root, verifying their original inode before use.
const MAX_OPEN_DIRS: usize = 64;

struct Frame {
    size: EntrySize,
    children: std::vec::IntoIter<OsString>,
    fd: Option<File>,
    identity: (u64, u64),
}

/// Ordered one-to-one with ScanReport.files, including the root-file case.
pub struct FileIdentity {
    pub device_id: u64,
    pub inode: u64,
    pub link_count: u64,
}

fn children(dir: &File, path: &Path, report: &mut ScanReport) -> Vec<OsString> {
    let mut entries = Vec::new();
    match fs_secure::directory_reader(dir) {
        Ok(mut reader) => {
            while let Some(entry) = reader.read() {
                match entry {
                    Ok(entry)
                        if entry.file_name().to_bytes() != b"."
                            && entry.file_name().to_bytes() != b".." =>
                    {
                        entries.push(OsString::from_vec(entry.file_name().to_bytes().to_vec()));
                    }
                    Ok(_) => {}
                    Err(err) => report.errors.push(format!("{}: {err}", path.display())),
                }
            }
        }
        Err(err) => report.errors.push(format!("{}: {err}", path.display())),
    }
    // Stable first-seen hard-link ownership, independent of readdir order.
    entries.sort_unstable();
    entries
}

fn entry(path: PathBuf, metadata: &Metadata) -> EntrySize {
    EntrySize {
        path,
        apparent_bytes: metadata.len(),
        allocated_bytes: metadata.blocks().saturating_mul(512),
    }
}

/// Scan regular file data without following symlinks. Each hard-linked inode is
/// charged to its first path in sorted depth-first traversal, including the
/// directory ancestors of that path; other names still increase file_count.
/// Directory inode blocks and symlink data are not included.
pub fn scan(root: &Path, options: ScanOptions) -> io::Result<ScanReport> {
    Ok(walk(root, options, &[], false)?.0)
}

/// Skip exact paths; used by historical scans to exclude SQLite files.
pub fn scan_excluding(
    root: &Path,
    options: ScanOptions,
    excluded: &[PathBuf],
) -> io::Result<(ScanReport, Vec<FileIdentity>)> {
    walk(root, options, excluded, true)
}

fn walk(
    root: &Path,
    options: ScanOptions,
    excluded: &[PathBuf],
    capture_identities: bool,
) -> io::Result<(ScanReport, Vec<FileIdentity>)> {
    if excluded.iter().any(|path| path == root) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "scan root is excluded",
        ));
    }
    let root_fd = fs_secure::open_root(root)?;
    let metadata = root_fd.metadata()?;
    if !metadata.is_dir() && !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "scan root must be a regular file or directory",
        ));
    }
    let mut report = ScanReport::new(root.to_path_buf());
    let mut identities = Vec::new();
    let root_dev = metadata.dev();
    let mut seen = HashSet::new();
    if metadata.is_file() {
        report.file_count = 1;
        report.add_file(entry(root.to_path_buf(), &metadata));
        if capture_identities {
            identities.push(FileIdentity {
                device_id: metadata.dev(),
                inode: metadata.ino(),
                link_count: metadata.nlink(),
            });
        }
        return Ok((report, identities));
    }

    report.directory_count = 1;
    let mut stack = vec![Frame {
        size: EntrySize {
            path: root.to_path_buf(),
            apparent_bytes: 0,
            allocated_bytes: 0,
        },
        children: children(&root_fd, root, &mut report).into_iter(),
        fd: Some(root_fd.try_clone()?),
        identity: (metadata.dev(), metadata.ino()),
    }];
    while let Some(frame) = stack.last_mut() {
        if let Some(name) = frame.children.next() {
            let path = frame.size.path.join(&name);
            if excluded.iter().any(|excluded| excluded == &path) {
                continue;
            }
            let reopened = if frame.fd.is_none() {
                let relative = match frame.size.path.strip_prefix(root) {
                    Ok(relative) => relative,
                    Err(_) => {
                        report.errors.push(format!(
                            "{}: cannot resolve root-relative path",
                            frame.size.path.display()
                        ));
                        frame.children = Vec::new().into_iter();
                        continue;
                    }
                };
                match fs_secure::open_relative_dir(&root_fd, relative) {
                    Ok(fd)
                        if fd
                            .metadata()
                            .is_ok_and(|m| (m.dev(), m.ino()) == frame.identity) =>
                    {
                        Some(fd)
                    }
                    Ok(_) => {
                        report.errors.push(format!(
                            "{}: directory identity changed during scan",
                            frame.size.path.display()
                        ));
                        frame.children = Vec::new().into_iter();
                        continue;
                    }
                    Err(err) => {
                        report
                            .errors
                            .push(format!("{}: {err}", frame.size.path.display()));
                        frame.children = Vec::new().into_iter();
                        continue;
                    }
                }
            } else {
                None
            };
            let parent_fd = frame
                .fd
                .as_ref()
                .or(reopened.as_ref())
                .expect("frame has an anchored or reopened descriptor");
            let child = match fs_secure::open_child(parent_fd, OsStr::new(&name)) {
                Ok(fd) => fd,
                Err(err) => {
                    report.errors.push(format!("{}: {err}", path.display()));
                    continue;
                }
            };
            let metadata = match child.metadata() {
                Ok(metadata) => metadata,
                Err(err) => {
                    report.errors.push(format!("{}: {err}", path.display()));
                    continue;
                }
            };
            if options.one_file_system && metadata.dev() != root_dev {
                continue;
            }
            if metadata.is_dir() {
                report.directory_count = report.directory_count.saturating_add(1);
                let nested = children(&child, &path, &mut report);
                stack.push(Frame {
                    size: EntrySize {
                        path,
                        apparent_bytes: 0,
                        allocated_bytes: 0,
                    },
                    children: nested.into_iter(),
                    fd: (stack.len() < MAX_OPEN_DIRS).then_some(child),
                    identity: (metadata.dev(), metadata.ino()),
                });
            } else if metadata.is_file() {
                report.file_count = report.file_count.saturating_add(1);
                if seen.insert((metadata.dev(), metadata.ino())) {
                    let file = entry(path, &metadata);
                    frame.size.add(&file);
                    report.add_file(file);
                    if capture_identities {
                        identities.push(FileIdentity {
                            device_id: metadata.dev(),
                            inode: metadata.ino(),
                            link_count: metadata.nlink(),
                        });
                    }
                }
            }
        } else {
            let finished = stack.pop().expect("stack was nonempty").size;
            if let Some(parent) = stack.last_mut() {
                parent.size.add(&finished);
                report.directories.push(finished);
            }
        }
    }
    Ok((report, identities))
}
