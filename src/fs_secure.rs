//! Descriptor-anchored path opening for untrusted filesystem trees.
//! `O_PATH|O_NOFOLLOW` checks each component; children are opened relative to
//! the verified parent, never by re-resolving the displayed absolute path.
use rustix::fs::{self, Mode, OFlags};
use std::fs::File;
use std::io;
use std::path::{Component, Path};

fn io_error(err: rustix::io::Errno) -> io::Error {
    io::Error::from_raw_os_error(err.raw_os_error())
}

pub(crate) fn open_child(parent: &File, name: &std::ffi::OsStr) -> io::Result<File> {
    fs::openat(
        parent,
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(File::from)
    .map_err(io_error)
}

pub(crate) fn open_root(path: &Path) -> io::Result<File> {
    if path.as_os_str().is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "empty root path"));
    }
    let base = if path.is_absolute() { "/" } else { "." };
    let mut current = fs::openat(
        fs::CWD,
        base,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(File::from)
    .map_err(io_error)?;
    for component in path.components() {
        let name = match component {
            Component::RootDir | Component::CurDir => continue,
            Component::Normal(name) => name,
            Component::ParentDir => std::ffi::OsStr::new(".."),
            Component::Prefix(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unsupported path prefix",
                ));
            }
        };
        let next = open_child(&current, name)?;
        if next.metadata()?.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "symlink in scan path",
            ));
        }
        current = next;
    }
    Ok(current)
}

pub(crate) fn open_relative_dir(root: &File, relative: &Path) -> io::Result<File> {
    let mut current = root.try_clone()?;
    for component in relative.components() {
        let Component::Normal(name) = component else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "non-relative child path",
            ));
        };
        let next = open_child(&current, name)?;
        if !next.metadata()?.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "directory replaced while scanning",
            ));
        }
        current = next;
    }
    Ok(current)
}

pub(crate) fn directory_reader(dir: &File) -> io::Result<rustix::fs::Dir> {
    let fd = fs::openat(
        dir,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(io_error)?;
    rustix::fs::Dir::new(fd).map_err(io_error)
}
