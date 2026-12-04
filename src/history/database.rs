use super::{DirectoryRecord, FileRecord, Result, Snapshot, SnapshotData};
use crate::{ScanOptions, fs_secure, growth::is_log_candidate, scanner::scan_excluding};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const SCHEMA: &str = "
CREATE TABLE monitored_roots(id INTEGER PRIMARY KEY, path BLOB NOT NULL, one_file_system INTEGER NOT NULL CHECK(one_file_system IN (0,1)), UNIQUE(path, one_file_system));
CREATE TABLE snapshots(id INTEGER PRIMARY KEY, root_id INTEGER NOT NULL REFERENCES monitored_roots(id), timestamp_ms INTEGER NOT NULL, total_allocated_bytes INTEGER NOT NULL, total_apparent_bytes INTEGER NOT NULL, file_count INTEGER NOT NULL, directory_count INTEGER NOT NULL, error_count INTEGER NOT NULL, complete INTEGER NOT NULL CHECK(complete IN (0,1)));
CREATE TABLE file_entries(snapshot_id INTEGER NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE, relative_path BLOB NOT NULL, device_id INTEGER NOT NULL, inode INTEGER NOT NULL, link_count INTEGER NOT NULL, apparent_bytes INTEGER NOT NULL, allocated_bytes INTEGER NOT NULL, is_log_candidate INTEGER NOT NULL CHECK(is_log_candidate IN (0,1)), PRIMARY KEY(snapshot_id,relative_path));
CREATE TABLE directory_entries(snapshot_id INTEGER NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE, relative_path BLOB NOT NULL, apparent_bytes INTEGER NOT NULL, allocated_bytes INTEGER NOT NULL, PRIMARY KEY(snapshot_id,relative_path));
CREATE TABLE scan_errors(snapshot_id INTEGER NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE, message TEXT NOT NULL);
CREATE INDEX snapshots_root_id ON snapshots(root_id,id DESC);
CREATE INDEX files_identity ON file_entries(snapshot_id,device_id,inode);
PRAGMA user_version = 1;
";

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn num(value: u64) -> Result<i64> {
    Ok(i64::try_from(value)
        .map_err(|_| invalid("metadata value exceeds SQLite signed integer range"))?)
}

fn blob(path: &Path) -> Vec<u8> {
    path.as_os_str().as_bytes().to_vec()
}

fn path(bytes: Vec<u8>) -> PathBuf {
    PathBuf::from(OsString::from_vec(bytes))
}

pub fn normalize_root(root: &Path) -> Result<PathBuf> {
    if root.exists() {
        let anchored = fs_secure::open_root(root)?.metadata()?;
        let canonical = root.canonicalize()?;
        let resolved = fs_secure::open_root(&canonical)?.metadata()?;
        if (anchored.dev(), anchored.ino()) != (resolved.dev(), resolved.ino()) {
            return Err(invalid("root identity changed during canonicalization").into());
        }
        Ok(canonical)
    } else if root.is_absolute() {
        Ok(root.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(root))
    }
}

pub fn default_db_path() -> Result<PathBuf> {
    if let Some(state) = std::env::var_os("XDG_STATE_HOME")
        && Path::new(&state).is_absolute()
    {
        return Ok(PathBuf::from(state).join("disksentry/history.db"));
    }
    let home = std::env::var_os("HOME").ok_or_else(|| invalid("HOME is unset; specify --db"))?;
    Ok(PathBuf::from(home).join(".local/state/disksentry/history.db"))
}

/// Exact database and sidecar paths for the scanner's exclusion list.
pub fn db_exclusions(location: &Path) -> Result<Vec<PathBuf>> {
    let db = if location.exists() {
        location.canonicalize()?
    } else {
        let absolute = if location.is_absolute() {
            location.to_path_buf()
        } else {
            std::env::current_dir()?.join(location)
        };
        if let (Some(parent), Some(name)) = (absolute.parent(), absolute.file_name()) {
            if parent.exists() {
                parent.canonicalize()?.join(name)
            } else {
                absolute
            }
        } else {
            absolute
        }
    };
    let mut paths = vec![db.clone()];
    for suffix in ["-journal", "-wal", "-shm"] {
        let mut name = db.as_os_str().to_os_string();
        name.push(suffix);
        paths.push(PathBuf::from(name));
    }
    Ok(paths)
}

pub struct HistoryDb {
    connection: Connection,
    pub path: PathBuf,
}

impl HistoryDb {
    /// Read-only history access: never initializes a schema or changes permissions.
    pub fn open_readonly(location: &Path) -> Result<Self> {
        let metadata = fs::symlink_metadata(location)?;
        if !metadata.is_file() {
            return Err(invalid("history database must be a regular file, not a symlink").into());
        }
        // A read-only SQLite connection to a WAL-mode database may create its
        // -wal/-shm sidecars. Refuse it before SQLite opens the pathname.
        let mut header = [0u8; 20];
        match fs::File::open(location)?.read_exact(&mut header) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {}
            Err(err) => return Err(err.into()),
        }
        if header.starts_with(b"SQLite format 3\0") && (header[18] == 2 || header[19] == 2) {
            let mut wal = location.as_os_str().to_os_string();
            wal.push("-wal");
            let mut shm = location.as_os_str().to_os_string();
            shm.push("-shm");
            let wal = PathBuf::from(wal);
            let shm = PathBuf::from(shm);
            if ![&wal, &shm]
                .iter()
                .all(|path| fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file()))
            {
                return Err(invalid("WAL-mode history requires existing -wal and -shm sidecars; checkpoint the database first").into());
            }
        }
        let connection = Connection::open_with_flags(location, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let version: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
        if version != 1 {
            return Err(invalid(format!("unsupported history schema version {version}")).into());
        }
        connection.prepare("SELECT root_id,timestamp_ms,complete FROM snapshots LIMIT 0")?;
        connection.prepare("SELECT relative_path,device_id,inode,link_count,allocated_bytes FROM file_entries LIMIT 0")?;
        Ok(Self {
            connection,
            path: location.canonicalize()?,
        })
    }

    /// Load only the newest two snapshots for a root and scan setting.
    pub fn latest_pair_for(
        &self,
        root: &Path,
        one_file_system: bool,
    ) -> Result<Option<(SnapshotData, SnapshotData)>> {
        let root = blob(&normalize_root(root)?);
        let mut statement = self.connection.prepare("SELECT s.id FROM snapshots s JOIN monitored_roots r ON s.root_id=r.id WHERE r.path=?1 AND r.one_file_system=?2 ORDER BY s.id DESC LIMIT 2")?;
        let ids = statement
            .query_map(params![root, one_file_system], |row| row.get::<_, i64>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if ids.len() < 2 {
            return Ok(None);
        }
        let previous = self
            .load(ids[1])?
            .ok_or_else(|| invalid("previous snapshot missing"))?;
        let current = self
            .load(ids[0])?
            .ok_or_else(|| invalid("latest snapshot missing"))?;
        Ok(Some((previous, current)))
    }

    pub fn open(location: &Path) -> Result<Self> {
        let parent = location
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        if !parent.exists() {
            fs::create_dir_all(parent)?;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        }
        let new_file = match fs::symlink_metadata(location) {
            Ok(metadata) if metadata.is_file() => false,
            Ok(_) => {
                return Err(
                    invalid("history database must be a regular file, not a symlink").into(),
                );
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => true,
            Err(err) => return Err(err.into()),
        };
        // Only new files are created up front. An incompatible existing file
        // must not have its permissions changed merely because it was probed.
        if new_file {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(location)?;
        }
        let original = fs_secure::open_root(location)?.metadata()?;
        let mut connection = Connection::open(location)?;
        connection.busy_timeout(Duration::from_secs(5))?;
        connection.execute_batch("PRAGMA foreign_keys = ON;")?;
        let version: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
        match version {
            0 => {
                let objects: i64 = connection.query_row(
                    "SELECT count(*) FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'",
                    [],
                    |r| r.get(0),
                )?;
                if objects != 0 {
                    return Err(invalid(
                        "unversioned nonempty database; refusing to overwrite history",
                    )
                    .into());
                }
                // Include the version marker in the same atomic schema commit.
                // A crash cannot leave half-created v0 tables behind.
                let transaction = connection.transaction()?;
                transaction.execute_batch(SCHEMA)?;
                transaction.commit()?;
            }
            1 => {
                // A version label alone is insufficient evidence of a valid schema.
                for table in [
                    "monitored_roots",
                    "snapshots",
                    "file_entries",
                    "directory_entries",
                    "scan_errors",
                ] {
                    let exists: i64 = connection.query_row(
                        "SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?1",
                        [table],
                        |r| r.get(0),
                    )?;
                    if exists != 1 {
                        return Err(invalid(format!("history schema v1 missing {table}")).into());
                    }
                }
                let mut columns = connection.prepare("PRAGMA table_info(file_entries)")?;
                let names: Vec<String> = columns
                    .query_map([], |row| row.get(1))?
                    .collect::<rusqlite::Result<_>>()?;
                for expected in [
                    "relative_path",
                    "device_id",
                    "inode",
                    "link_count",
                    "apparent_bytes",
                    "allocated_bytes",
                    "is_log_candidate",
                ] {
                    if !names.iter().any(|name| name == expected) {
                        return Err(invalid(format!(
                            "history schema v1 missing file_entries.{expected}; migration required"
                        ))
                        .into());
                    }
                }
            }
            _ => {
                return Err(invalid(format!(
                    "unsupported history schema version {version}; migration required"
                ))
                .into());
            }
        }
        let db_path = location.canonicalize()?;
        let file = fs::File::open(&db_path)?;
        let current = file.metadata()?;
        if (original.dev(), original.ino()) != (current.dev(), current.ino()) {
            return Err(invalid("history database path changed identity while opening").into());
        }
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        Ok(Self {
            connection,
            path: db_path,
        })
    }

    pub fn connection(&self) -> &Connection {
        &self.connection
    }

    /// Scans once, then commits every row and its summary in one transaction.
    /// timestamp_ms is injectable for deterministic interval tests.
    pub fn snapshot_at(
        &mut self,
        root: &Path,
        one_file_system: bool,
        timestamp_ms: i64,
    ) -> Result<Snapshot> {
        if !(0..=253402300799000).contains(&timestamp_ms) {
            return Err(invalid("timestamp outside supported UTC range").into());
        }
        let root = normalize_root(root)?;
        let excluded = db_exclusions(&self.path)?;
        let (report, identities) =
            scan_excluding(&root, ScanOptions { one_file_system }, &excluded)?;
        if report.files.len() != identities.len() {
            return Err(invalid("scanner file identities out of sync").into());
        }
        // Reject *before* writing anything so SQLite cannot wrap u64s.
        let allocated = num(report.allocated_bytes)?;
        let apparent = num(report.apparent_bytes)?;
        let files = num(report.file_count)?;
        let dirs = num(report.directory_count)?;
        let errors = i64::try_from(report.errors.len())?;
        // Validate per-entry values during the transaction; any failure rolls
        // back the snapshot, avoiding a second in-memory copy of every path.
        let tx = self.connection.transaction()?;
        tx.execute(
            "INSERT OR IGNORE INTO monitored_roots(path,one_file_system) VALUES (?1,?2)",
            params![blob(&root), one_file_system],
        )?;
        let root_id: i64 = tx.query_row(
            "SELECT id FROM monitored_roots WHERE path=?1 AND one_file_system=?2",
            params![blob(&root), one_file_system],
            |r| r.get(0),
        )?;
        tx.execute("INSERT INTO snapshots(root_id,timestamp_ms,total_allocated_bytes,total_apparent_bytes,file_count,directory_count,error_count,complete) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)", params![root_id,timestamp_ms,allocated,apparent,files,dirs,errors,errors == 0])?;
        let id = tx.last_insert_rowid();
        {
            let mut statement = tx.prepare("INSERT INTO file_entries(snapshot_id,relative_path,device_id,inode,link_count,apparent_bytes,allocated_bytes,is_log_candidate) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)")?;
            for (file, identity) in report.files.iter().zip(identities.iter()) {
                statement.execute(params![
                    id,
                    blob(file.path.strip_prefix(&root)?),
                    num(identity.device_id)?,
                    num(identity.inode)?,
                    num(identity.link_count)?,
                    num(file.apparent_bytes)?,
                    num(file.allocated_bytes)?,
                    is_log_candidate(&file.path)
                ])?;
            }
        }
        {
            let mut statement = tx.prepare("INSERT INTO directory_entries(snapshot_id,relative_path,apparent_bytes,allocated_bytes) VALUES (?1,?2,?3,?4)")?;
            for dir in &report.directories {
                statement.execute(params![
                    id,
                    blob(dir.path.strip_prefix(&root)?),
                    num(dir.apparent_bytes)?,
                    num(dir.allocated_bytes)?
                ])?;
            }
        }
        {
            let mut statement =
                tx.prepare("INSERT INTO scan_errors(snapshot_id,message) VALUES (?1,?2)")?;
            for error in &report.errors {
                statement.execute(params![id, error])?;
            }
        }
        tx.commit()?;
        self.get_summary(id)?
            .ok_or_else(|| invalid("inserted snapshot missing").into())
    }

    pub fn snapshot(&mut self, root: &Path, one_file_system: bool) -> Result<Snapshot> {
        let timestamp = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
        self.snapshot_at(root, one_file_system, timestamp)
    }

    fn summary_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Snapshot> {
        Ok(Snapshot {
            id: row.get(0)?,
            root: path(row.get(1)?),
            one_file_system: row.get(2)?,
            timestamp_ms: row.get(3)?,
            timestamp_utc: row.get(4)?,
            total_allocated_bytes: row.get(5)?,
            total_apparent_bytes: row.get(6)?,
            file_count: row.get(7)?,
            directory_count: row.get(8)?,
            error_count: row.get(9)?,
            complete: row.get(10)?,
            errors: Vec::new(),
            allocated_change_bytes: None,
        })
    }

    fn get_summary(&self, id: i64) -> Result<Option<Snapshot>> {
        let mut result = self.connection.query_row("SELECT s.id,r.path,r.one_file_system,s.timestamp_ms,strftime('%Y-%m-%dT%H:%M:%fZ',s.timestamp_ms / 1000.0,'unixepoch'),s.total_allocated_bytes,s.total_apparent_bytes,s.file_count,s.directory_count,s.error_count,s.complete FROM snapshots s JOIN monitored_roots r ON r.id=s.root_id WHERE s.id=?1", [id], Self::summary_row).optional()?;
        if let Some(summary) = &mut result {
            let mut statement = self
                .connection
                .prepare("SELECT message FROM scan_errors WHERE snapshot_id=?1 ORDER BY rowid")?;
            summary.errors = statement
                .query_map([id], |row| row.get(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
        }
        Ok(result)
    }

    pub fn history(&self, root: &Path, limit: usize) -> Result<Vec<Snapshot>> {
        let root = blob(&normalize_root(root)?);
        let limit = i64::try_from(limit)?;
        let mut statement = self.connection.prepare("SELECT s.id,r.path,r.one_file_system,s.timestamp_ms,strftime('%Y-%m-%dT%H:%M:%fZ',s.timestamp_ms / 1000.0,'unixepoch'),s.total_allocated_bytes,s.total_apparent_bytes,s.file_count,s.directory_count,s.error_count,s.complete, (SELECT prev.total_allocated_bytes FROM snapshots prev WHERE prev.root_id=s.root_id AND prev.id<s.id ORDER BY prev.id DESC LIMIT 1) FROM snapshots s JOIN monitored_roots r ON r.id=s.root_id WHERE r.path=?1 ORDER BY s.id DESC LIMIT ?2")?;
        let mut snapshots: Vec<Snapshot> = statement
            .query_map(params![root, limit], |row| {
                let mut summary = Self::summary_row(row)?;
                let previous: Option<i64> = row.get(11)?;
                summary.allocated_change_bytes = previous
                    .map(|prev| i128::from(summary.total_allocated_bytes) - i128::from(prev));
                Ok(summary)
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut errors = self
            .connection
            .prepare("SELECT message FROM scan_errors WHERE snapshot_id=?1 ORDER BY rowid")?;
        for snapshot in &mut snapshots {
            snapshot.errors = errors
                .query_map([snapshot.id], |row| row.get(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
        }
        Ok(snapshots)
    }

    pub fn select_pair(
        &self,
        root: &Path,
        from_id: Option<i64>,
        to_id: Option<i64>,
    ) -> Result<(SnapshotData, SnapshotData)> {
        if from_id.is_some() != to_id.is_some() {
            return Err(invalid("use --from-id and --to-id together").into());
        }
        let root = normalize_root(root)?;
        let (from, to) = if let (Some(from), Some(to)) = (from_id, to_id) {
            let from = self
                .load(from)?
                .ok_or_else(|| invalid(format!("snapshot ID {from} not found")))?;
            let to = self
                .load(to)?
                .ok_or_else(|| invalid(format!("snapshot ID {to} not found")))?;
            (from, to)
        } else {
            let latest = self.history(&root, 1)?;
            let Some(latest) = latest.first() else {
                return Err(invalid(
                    "fewer than two snapshots; run `detective snapshot PATH` twice",
                )
                .into());
            };
            let mut statement = self.connection.prepare("SELECT s.id FROM snapshots s JOIN monitored_roots r ON r.id=s.root_id WHERE r.path=?1 AND r.one_file_system=?2 AND s.id<?3 ORDER BY s.id DESC LIMIT 1")?;
            let previous: Option<i64> = statement
                .query_row(
                    params![blob(&root), latest.one_file_system, latest.id],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(previous) = previous else {
                return Err(invalid("fewer than two compatible snapshots; run `detective snapshot PATH` again with the same --one-file-system setting").into());
            };
            (
                self.load(previous)?
                    .ok_or_else(|| invalid("previous snapshot missing"))?,
                self.load(latest.id)?
                    .ok_or_else(|| invalid("latest snapshot missing"))?,
            )
        };
        if from.snapshot.root != root || to.snapshot.root != root {
            return Err(invalid("selected snapshot IDs must belong to the requested root").into());
        }
        if from.snapshot.one_file_system != to.snapshot.one_file_system {
            return Err(
                invalid("selected snapshots use incompatible --one-file-system settings").into(),
            );
        }
        if from.snapshot.id >= to.snapshot.id {
            return Err(invalid("--from-id must be older than --to-id").into());
        }
        Ok((from, to))
    }

    pub fn load(&self, id: i64) -> Result<Option<SnapshotData>> {
        let Some(snapshot) = self.get_summary(id)? else {
            return Ok(None);
        };
        let mut statement = self.connection.prepare("SELECT relative_path,device_id,inode,link_count,apparent_bytes,allocated_bytes,is_log_candidate FROM file_entries WHERE snapshot_id=?1 ORDER BY relative_path")?;
        let files = statement
            .query_map([id], |r| {
                Ok(FileRecord {
                    relative_path: path(r.get(0)?),
                    device_id: r.get(1)?,
                    inode: r.get(2)?,
                    link_count: r.get(3)?,
                    apparent_bytes: r.get(4)?,
                    allocated_bytes: r.get(5)?,
                    is_log_candidate: r.get(6)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut statement = self.connection.prepare("SELECT relative_path,apparent_bytes,allocated_bytes FROM directory_entries WHERE snapshot_id=?1 ORDER BY relative_path")?;
        let directories = statement
            .query_map([id], |r| {
                Ok(DirectoryRecord {
                    relative_path: path(r.get(0)?),
                    apparent_bytes: r.get(1)?,
                    allocated_bytes: r.get(2)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(Some(SnapshotData {
            snapshot,
            files,
            directories,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::num;

    #[test]
    fn rejects_sqlite_integer_overflow() {
        assert_eq!(num(i64::MAX as u64).unwrap(), i64::MAX);
        assert!(num(u64::MAX).is_err());
    }
}
