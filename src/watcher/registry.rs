use crate::{fs_secure, watcher::growth::Baselines};
use inotify::{Inotify, WatchDescriptor, WatchMask};
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::fs::{File, Metadata};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Instant;

const MASK: WatchMask = WatchMask::from_bits_retain(
    WatchMask::CREATE.bits()
        | WatchMask::DELETE.bits()
        | WatchMask::MODIFY.bits()
        | WatchMask::CLOSE_WRITE.bits()
        | WatchMask::ATTRIB.bits()
        | WatchMask::MOVED_FROM.bits()
        | WatchMask::MOVED_TO.bits()
        | WatchMask::DELETE_SELF.bits()
        | WatchMask::MOVE_SELF.bits()
        | WatchMask::DONT_FOLLOW.bits()
        | WatchMask::ONLYDIR.bits(),
);

#[derive(Clone)]
pub struct Directory {
    pub path: PathBuf,
    pub device_id: u64,
    pub inode: u64,
}

pub struct Registry {
    root: PathBuf,
    root_fd: File,
    root_dev: u64,
    root_ino: u64,
    directories: HashMap<WatchDescriptor, Directory>,
    by_path: HashMap<PathBuf, WatchDescriptor>,
}

impl Registry {
    pub fn new(root: PathBuf, root_dev: u64, root_ino: u64) -> io::Result<Self> {
        Ok(Self {
            root_fd: fs_secure::open_root(&root)?,
            root,
            root_dev,
            root_ino,
            directories: HashMap::new(),
            by_path: HashMap::new(),
        })
    }
    pub fn count(&self) -> usize {
        self.directories.len()
    }
    pub fn root(&self) -> &Path {
        &self.root
    }
    pub fn root_valid(&self) -> bool {
        fs_secure::open_root(&self.root)
            .and_then(|fd| fd.metadata())
            .is_ok_and(|m| m.is_dir() && m.dev() == self.root_dev && m.ino() == self.root_ino)
    }
    pub fn directory(&self, wd: &WatchDescriptor) -> Option<&Directory> {
        self.directories.get(wd)
    }
    pub fn identity_at_path(&self, path: &Path) -> Option<(u64, u64)> {
        let wd = self.by_path.get(path)?;
        self.directories.get(wd).map(|d| (d.device_id, d.inode))
    }

    fn directory_fd(&self, path: &Path) -> io::Result<File> {
        let relative = path.strip_prefix(&self.root).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "path outside watched root")
        })?;
        fs_secure::open_relative_dir(&self.root_fd, relative)
    }

    pub fn path_matches(&self, dir: &Directory) -> bool {
        self.directory_fd(&dir.path)
            .and_then(|fd| fd.metadata())
            .is_ok_and(|m| (m.dev(), m.ino()) == (dir.device_id, dir.inode))
    }

    /// Look up an event's child relative to the verified parent watch.
    pub fn child_metadata(&self, path: &Path) -> io::Result<Metadata> {
        let parent = path
            .parent()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no watched parent"))?;
        let expected = self
            .identity_at_path(parent)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "parent is not watched"))?;
        let fd = self.directory_fd(parent)?;
        let metadata = fd.metadata()?;
        if (metadata.dev(), metadata.ino()) != expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "watched parent identity changed",
            ));
        }
        let name = path
            .file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing child name"))?;
        fs_secure::open_child(&fd, name)?.metadata()
    }

    /// Register before listing children, then observe currently present files.
    /// The unavoidable creation-to-registration gap is reported by the caller.
    pub fn register_subtree(
        &mut self,
        backend: &mut Inotify,
        root: &Path,
        recursive: bool,
        one_file_system: bool,
        baselines: &mut Baselines,
        now: Instant,
    ) -> io::Result<Vec<String>> {
        let mut warnings = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        let mut discovered = HashSet::new();
        while let Some(dir) = stack.pop() {
            if !discovered.insert(dir.clone()) {
                continue;
            }
            let descriptor = match self.directory_fd(&dir) {
                Ok(fd) => fd,
                Err(err) if dir == self.root => return Err(err),
                Err(err) => {
                    warnings.push(format!("{}: {err}", dir.display()));
                    continue;
                }
            };
            let meta = match descriptor.metadata() {
                Ok(meta) if meta.is_dir() && (!one_file_system || meta.dev() == self.root_dev) => {
                    meta
                }
                Ok(_) => continue, // symlink, non-directory, or foreign device
                Err(err) if dir == self.root => return Err(err),
                Err(err) => {
                    warnings.push(format!("{}: {err}", dir.display()));
                    continue;
                }
            };
            if let Some(id) = self.identity_at_path(&dir) {
                if id == (meta.dev(), meta.ino()) {
                    continue;
                }
                self.remove_subtree(backend, &dir);
                baselines.remove_subtree(&dir);
                warnings.push(format!(
                    "{}: replaced watched directory; old mapping invalid",
                    dir.display()
                ));
            }
            // The procfd path refers to this verified directory descriptor;
            // `/.` makes the final component a directory, not a symlink.
            let anchored_path = format!("/proc/self/fd/{}/.", descriptor.as_raw_fd());
            let wd = match backend.watches().add(&anchored_path, MASK) {
                Ok(wd) => wd,
                Err(err) if dir == self.root => return Err(err),
                Err(err) => {
                    warnings.push(format!("cannot watch {}: {err}; check /proc/sys/fs/inotify/max_user_watches and max_user_instances",dir.display()));
                    continue;
                }
            };
            if self.directories.contains_key(&wd) {
                warnings.push(format!(
                    "duplicate inotify descriptor for {} (possible bind mount); coverage uncertain",
                    dir.display()
                ));
                continue;
            }
            self.by_path.insert(dir.clone(), wd.clone());
            self.directories.insert(
                wd,
                Directory {
                    path: dir.clone(),
                    device_id: meta.dev(),
                    inode: meta.ino(),
                },
            );
            match fs_secure::directory_reader(&descriptor) {
                Ok(mut entries) => {
                    while let Some(entry) = entries.read() {
                        match entry {
                            Ok(entry) => {
                                let name = entry.file_name().to_bytes();
                                if name == b"." || name == b".." {
                                    continue;
                                }
                                let name = OsStr::from_bytes(name);
                                let path = dir.join(name);
                                match fs_secure::open_child(&descriptor, name)
                                    .and_then(|fd| fd.metadata())
                                {
                                    Ok(meta) if meta.is_file() => {
                                        baselines.observe_initial(path, &meta, now)
                                    }
                                    Ok(meta)
                                        if recursive
                                            && meta.is_dir()
                                            && (!one_file_system
                                                || meta.dev() == self.root_dev) =>
                                    {
                                        stack.push(path)
                                    }
                                    Ok(_) => {}
                                    Err(err) => warnings.push(format!("{}: {err}", path.display())),
                                }
                            }
                            Err(err) => warnings.push(format!("{}: {err}", dir.display())),
                        }
                    }
                }
                Err(err) => warnings.push(format!("{}: {err}", dir.display())),
            }
        }
        Ok(warnings)
    }

    pub fn relocate(&mut self, backend: &mut Inotify, old: &Path, new: &Path) -> bool {
        let affected: Vec<_> = self
            .directories
            .iter()
            .filter_map(|(wd, dir)| {
                dir.path
                    .strip_prefix(old)
                    .ok()
                    .map(|suffix| (wd.clone(), new.join(suffix)))
            })
            .collect();
        if affected.is_empty() {
            return false;
        }
        // Renaming an empty directory over another watched empty directory
        // invalidates the destination's old descriptor.
        self.remove_subtree(backend, new);
        for (wd, path) in affected {
            if let Some(dir) = self.directories.get_mut(&wd) {
                self.by_path.remove(&dir.path);
                dir.path = path.clone();
                self.by_path.insert(path, wd);
            }
        }
        true
    }

    pub fn remove_subtree(&mut self, backend: &mut Inotify, path: &Path) {
        let keys: Vec<_> = self
            .directories
            .iter()
            .filter(|(_, dir)| dir.path.starts_with(path))
            .map(|(wd, _)| wd.clone())
            .collect();
        for wd in keys {
            if let Some(dir) = self.directories.remove(&wd) {
                self.by_path.remove(&dir.path);
                let _ = backend.watches().remove(wd);
            }
        }
    }

    pub fn remove_descriptor(&mut self, wd: &WatchDescriptor) -> Option<Directory> {
        let dir = self.directories.remove(wd)?;
        self.by_path.remove(&dir.path);
        Some(dir)
    }
}

#[cfg(test)]
mod tests {
    use super::Registry;
    use crate::watcher::growth::Baselines;
    use inotify::Inotify;
    use std::fs;
    use std::os::unix::fs::MetadataExt;
    use std::time::Instant;

    #[test]
    fn device_id_boundary_policy_skips_foreign_subtree() {
        let root = tempfile::tempdir().unwrap();
        let meta = fs::metadata(root.path()).unwrap();
        let mut registry = Registry::new(
            root.path().to_path_buf(),
            meta.dev().wrapping_add(1),
            meta.ino(),
        )
        .unwrap();
        let mut backend = Inotify::init().unwrap();
        let mut baseline = Baselines::new();
        registry
            .register_subtree(
                &mut backend,
                root.path(),
                true,
                true,
                &mut baseline,
                Instant::now(),
            )
            .unwrap();
        assert_eq!(registry.count(), 0);
        registry
            .register_subtree(
                &mut backend,
                root.path(),
                true,
                false,
                &mut baseline,
                Instant::now(),
            )
            .unwrap();
        assert_eq!(registry.count(), 1);
    }
}
