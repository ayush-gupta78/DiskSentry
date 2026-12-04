mod events;
mod growth;
mod registry;
mod types;

pub use types::{Coverage, Record, WatchOptions};

use crate::fs_secure;
use events::{MoveFrom, Moves, PendingWrites};
use growth::Baselines;
use inotify::{EventMask, Inotify, WatchDescriptor};
use registry::Registry;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use std::ffi::OsString;

use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

struct RawEvent {
    wd: WatchDescriptor,
    mask: EventMask,
    cookie: u32,
    name: Option<OsString>,
}

/// Foreground, single-threaded inotify session. The caller owns signal policy
/// and output; only `run` reads kernel events. No SQLite or /proc operations.
pub struct Monitor {
    backend: Inotify,
    registry: Registry,
    baselines: Baselines,
    moves: Moves,
    writes: PendingWrites,
    options: WatchOptions,
    coverage: Coverage,
    complete: bool,
    startup: Vec<Record>,
    fatal: Option<String>,
    generation: u64,
}

impl Monitor {
    pub fn start(root: &Path, options: WatchOptions) -> io::Result<Self> {
        if options.duration_secs == Some(0) || options.debounce_ms > 60_000 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "duration must be positive and debounce at most 60000 ms",
            ));
        }
        let meta = fs_secure::open_root(root)?.metadata()?;
        if !meta.is_dir() || meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "watch root must be an existing directory, not a symlink",
            ));
        }
        let root = root.canonicalize()?;
        let mut backend = Inotify::init()?; // crate sets IN_NONBLOCK | IN_CLOEXEC
        let mut registry = Registry::new(root.clone(), meta.dev(), meta.ino())?;
        if !registry.root_valid() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "watch root changed before registration",
            ));
        }
        let mut baselines = Baselines::new();
        let warnings = registry.register_subtree(
            &mut backend,
            &root,
            options.recursive,
            options.one_file_system,
            &mut baselines,
            Instant::now(),
        )?;
        if !registry.root_valid() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "watch root changed during registration",
            ));
        }
        let complete = warnings.is_empty();
        let mut monitor = Self {
            backend,
            registry,
            baselines,
            moves: Moves::new(),
            writes: PendingWrites::new(),
            options,
            coverage: if complete {
                Coverage::Active
            } else {
                Coverage::Degraded
            },
            complete,
            startup: Vec::new(),
            fatal: None,
            generation: 0,
        };
        let mut start = monitor.record("initialized");
        start.path = Some(root);
        start.message = Some(format!(
            "{} directory watches registered; initial traversal can miss pre-registration changes",
            monitor.registry.count()
        ));
        monitor.startup.push(start);
        monitor.startup.push(monitor.message("coverage_warning","Initial registration has a race window; no claim of continuous coverage before watches were installed."));
        for warning in warnings {
            monitor
                .startup
                .push(monitor.message("coverage_warning", &warning));
        }
        Ok(monitor)
    }

    pub fn watch_count(&self) -> usize {
        self.registry.count()
    }
    pub fn coverage(&self) -> Coverage {
        self.coverage
    }
    pub fn take_startup(&mut self) -> Vec<Record> {
        std::mem::take(&mut self.startup)
    }
    fn record(&self, kind: &str) -> Record {
        Record::new(kind, self.coverage, self.complete, self.registry.count())
    }
    fn message(&self, kind: &str, message: &str) -> Record {
        let mut record = self.record(kind);
        record.message = Some(message.into());
        record
    }
    fn degrade(&mut self, message: &str, output: &mut Vec<Record>) {
        self.complete = false;
        self.coverage = Coverage::Degraded;
        output.push(self.message("coverage_warning", message));
    }

    /// Recreate the inotify instance; explicitly discard old descriptors,
    /// rename cookies, debounced writes, and all previous growth baselines.
    /// Public for deterministic synthetic-overflow tests.
    pub fn inject_overflow(&mut self) -> Vec<Record> {
        let mut output = Vec::new();
        self.generation = self.generation.saturating_add(1);
        self.degrade(
            "IN_Q_OVERFLOW: kernel events lost; previous growth baseline invalid",
            &mut output,
        );
        output.push(self.message(
            "queue_overflow",
            "Event stream discontinuity; rebuilding watches and metadata baseline.",
        ));
        self.coverage = Coverage::Recovering;
        output.push(self.message(
            "recovering",
            "Replacing inotify instance; changes during recovery may be missed.",
        ));
        let root = self.registry.root().to_path_buf();
        self.moves.clear();
        self.writes.clear();
        self.baselines.clear();
        let result = (|| -> io::Result<(Inotify, Registry, Baselines, Vec<String>)> {
            if !self.registry.root_valid() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "monitored root disappeared or changed identity",
                ));
            }
            let meta = fs_secure::open_root(&root)?.metadata()?;
            if !meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "root disappeared during recovery",
                ));
            }
            let mut backend = Inotify::init()?;
            let mut registry = Registry::new(root.clone(), meta.dev(), meta.ino())?;
            let mut baselines = Baselines::new();
            let warnings = registry.register_subtree(
                &mut backend,
                &root,
                self.options.recursive,
                self.options.one_file_system,
                &mut baselines,
                Instant::now(),
            )?;
            if !registry.root_valid() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "root changed during recovery",
                ));
            }
            Ok((backend, registry, baselines, warnings))
        })();
        match result {
            Ok((backend, registry, baselines, warnings)) => {
                self.backend = backend;
                self.registry = registry;
                self.baselines = baselines;
                self.complete = warnings.is_empty();
                self.coverage = if self.complete {
                    Coverage::Active
                } else {
                    Coverage::Degraded
                };
                output.push(self.message(
                    "recovered",
                    "New baseline established; coverage before/during recovery was not continuous.",
                ));
                for warning in warnings {
                    self.degrade(&warning, &mut output);
                }
            }
            Err(err) => {
                self.coverage = Coverage::Degraded;
                self.complete = false;
                let message = format!("watch recovery failed: {err}");
                self.fatal = Some(message.clone());
                output.push(self.message("recovery_failed", &message));
            }
        }
        output
    }

    /// Wait through poll (never a busy loop), drain bounded read buffers, and
    /// flush pending modifications/rename cookies before graceful shutdown.
    pub fn run(
        &mut self,
        mut emit: impl FnMut(&Record) -> io::Result<()>,
        stop: Arc<AtomicBool>,
    ) -> io::Result<()> {
        for record in self.take_startup() {
            emit(&record)?;
        }
        let begin = Instant::now();
        let deadline = self
            .options
            .duration_secs
            .map(|seconds| begin + Duration::from_secs(seconds));
        let mut buffer = [0u8; 65536];
        loop {
            let now = Instant::now();
            if stop.load(Ordering::Relaxed) || deadline.is_some_and(|end| now >= end) {
                break;
            }
            if !self.registry.root_valid() {
                let mut lost = self.message(
                    "coverage_lost",
                    "Monitored root disappeared or changed identity; stopping.",
                );
                lost.coverage = Coverage::Degraded;
                lost.coverage_complete = false;
                emit(&lost)?;
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "watched root disappeared or changed identity",
                ));
            }
            for record in self.flush_due(now) {
                emit(&record)?;
            }
            if let Some(message) = &self.fatal {
                return Err(io::Error::other(message.clone()));
            }
            for record in self.expire_moves(now) {
                emit(&record)?;
            }
            let mut wait = Duration::from_millis(250);
            for next in [
                deadline,
                self.moves.next_deadline(),
                self.writes.next_deadline(),
            ]
            .into_iter()
            .flatten()
            {
                wait = wait.min(next.saturating_duration_since(Instant::now()));
            }
            let timeout = Timespec::try_from(wait)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid poll timeout"))?;
            let mut fds = [PollFd::new(&self.backend, PollFlags::IN)];
            match poll(&mut fds, Some(&timeout)) {
                Ok(0) => continue,
                Ok(_) => {}
                Err(err) if err == rustix::io::Errno::INTR => continue,
                Err(err) => return Err(io::Error::from_raw_os_error(err.raw_os_error())),
            }
            loop {
                let events = match self.backend.read_events(&mut buffer) {
                    Ok(events) => events
                        .map(|e| RawEvent {
                            wd: e.wd,
                            mask: e.mask,
                            cookie: e.cookie,
                            name: e.name.map(|n| n.to_os_string()),
                        })
                        .collect::<Vec<_>>(),
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) => return Err(err),
                };
                let mut recovered = false;
                for event in events {
                    let generation = self.generation;
                    for record in self.handle_event(event, Instant::now()) {
                        emit(&record)?;
                    }
                    if let Some(message) = &self.fatal {
                        return Err(io::Error::other(message.clone()));
                    }
                    if self.generation != generation {
                        recovered = true;
                        break;
                    }
                }
                if recovered {
                    break;
                }
            }
        }
        for record in self.flush_all() {
            emit(&record)?;
        }
        for from in self.moves.all() {
            for record in self.moved_out(from, "unmatched move at shutdown") {
                emit(&record)?;
            }
        }
        self.coverage = Coverage::Stopped;
        emit(&self.message(
            "stopped",
            "Foreground watcher stopped; no persistent snapshot was created.",
        ))?;
        Ok(())
    }

    fn flush_due(&mut self, now: Instant) -> Vec<Record> {
        let paths = self.writes.due(now);
        self.refresh_paths(paths, now)
    }
    fn flush_all(&mut self) -> Vec<Record> {
        let paths = self.writes.all();
        self.refresh_paths(paths, Instant::now())
    }
    fn refresh_paths(&mut self, paths: Vec<PathBuf>, now: Instant) -> Vec<Record> {
        let mut output = Vec::new();
        for path in paths {
            let observed = match self.registry.child_metadata(&path) {
                Ok(meta) => Ok(self.baselines.refresh_from(
                    &path,
                    &meta,
                    now,
                    self.options.min_growth,
                    self.options.logs_only,
                )),
                Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(err) => Err(err),
            };
            match observed {
                Ok(Some(observed)) => {
                    let mut rec = self.record(observed.kind);
                    rec.path = Some(path.clone());
                    rec.device_id = Some(observed.device_id);
                    rec.inode = Some(observed.inode);
                    rec.previous_allocated_bytes = observed.previous_allocated;
                    rec.current_allocated_bytes = Some(observed.current_allocated);
                    rec.allocated_growth_bytes = observed.allocated_delta;
                    rec.apparent_growth_bytes = observed.apparent_delta;
                    output.push(rec);
                    if let Some((elapsed, rate)) = observed.alert {
                        let mut alert = self.record("growth_alert");
                        alert.path = Some(path.clone());
                        alert.device_id = Some(observed.device_id);
                        alert.inode = Some(observed.inode);
                        alert.previous_allocated_bytes = observed.previous_allocated;
                        alert.current_allocated_bytes = Some(observed.current_allocated);
                        alert.allocated_growth_bytes = observed.allocated_delta;
                        alert.apparent_growth_bytes = observed.apparent_delta;
                        alert.elapsed_ms = Some(elapsed);
                        alert.average_rate_bytes_per_hour = Some(rate);
                        alert.message=Some(if crate::growth::is_log_candidate(&path) {"Observed log growth; investigate supported log rotation, never truncate automatically."} else {"Observed allocation increase; investigate the owner before acting."}.into());
                        output.push(alert);
                    }
                }
                Ok(None) => {
                    self.baselines.remove_path(&path);
                    output.push(self.message(
                        "metadata_unavailable",
                        &format!("{} was absent or not regular at refresh", path.display()),
                    ));
                }
                Err(err) => {
                    self.baselines.remove_path(&path);
                    self.degrade(
                        &format!("metadata refresh {}: {err}", path.display()),
                        &mut output,
                    );
                    if err.kind() == io::ErrorKind::InvalidData {
                        output.extend(self.inject_overflow());
                        break;
                    }
                }
            }
        }
        output
    }

    fn expire_moves(&mut self, now: Instant) -> Vec<Record> {
        let mut output = Vec::new();
        for from in self.moves.expire(now) {
            output
                .extend(self.moved_out(from, "unmatched move cookie expired; destination unknown"));
        }
        output
    }
    fn moved_out(&mut self, from: MoveFrom, reason: &str) -> Vec<Record> {
        let mut output = Vec::new();
        if from.is_dir {
            self.registry.remove_subtree(&mut self.backend, &from.path);
            self.baselines.remove_subtree(&from.path);
        } else {
            self.baselines.remove_path(&from.path);
        }
        self.writes.discard_prefix(&from.path, &self.baselines);
        let mut rec = self.record("moved_out");
        rec.path = Some(from.path);
        rec.is_dir = Some(from.is_dir);
        rec.cookie = Some(from.cookie);
        rec.message = Some(reason.into());
        output.push(rec);
        output
    }

    fn handle_event(&mut self, event: RawEvent, now: Instant) -> Vec<Record> {
        if event.mask.contains(EventMask::Q_OVERFLOW) {
            return self.inject_overflow();
        }
        let Some(dir) = self.registry.directory(&event.wd).cloned() else {
            return Vec::new();
        };
        let path = event
            .name
            .map_or_else(|| dir.path.clone(), |name| dir.path.join(name));
        let is_dir = event.mask.contains(EventMask::ISDIR);
        let mut output = Vec::new();
        if event.mask.contains(EventMask::IGNORED) {
            self.registry.remove_descriptor(&event.wd);
            if dir.path == self.registry.root() {
                self.degrade("Root watch invalidated; stopping.", &mut output);
                self.fatal = Some("root watch invalidated".into());
            } else {
                self.degrade(
                    "Subdirectory watch invalidated; rebuilding watch registry.",
                    &mut output,
                );
                output.extend(self.inject_overflow());
            }
            return output;
        }
        if event.mask.contains(EventMask::UNMOUNT) || event.mask.contains(EventMask::DELETE_SELF) {
            if dir.path == self.registry.root() {
                self.degrade(
                    "Monitored root was deleted or unmounted; stopping.",
                    &mut output,
                );
                self.fatal = Some("monitored root deleted or unmounted".into());
            } else {
                self.registry.remove_subtree(&mut self.backend, &dir.path);
                self.baselines.remove_subtree(&dir.path);
                self.writes.discard_prefix(&dir.path, &self.baselines);
                let mut rec = self.record("directory_removed");
                rec.path = Some(dir.path);
                rec.is_dir = Some(true);
                output.push(rec);
            }
            return output;
        }
        if event.mask.contains(EventMask::MOVE_SELF) {
            if dir.path == self.registry.root() && !self.registry.root_valid() {
                self.degrade("Monitored root moved; stopping.", &mut output);
                self.fatal = Some("monitored root moved".into());
            } else if !self.moves.suspended(&dir.path) && !self.registry.path_matches(&dir) {
                self.degrade(
                    "Watched directory path changed without a reliable move pair; rebuilding.",
                    &mut output,
                );
                output.extend(self.inject_overflow());
            }
            return output;
        }
        // An old watch may be outside the tree while its previous pathname
        // has been reused. CREATE/MOVED_TO on the parent describes a replacement.
        if dir.path != path
            && event
                .mask
                .intersects(EventMask::CREATE | EventMask::MOVED_TO)
            && let Some(old) = self.moves.take_reused_path(&path, event.cookie)
        {
            self.degrade(
                "Pathname reused while a move was pending; move correlation was lost.",
                &mut output,
            );
            output.extend(self.moved_out(
                old,
                "pathname reused before move correlation; original destination unknown",
            ));
        }
        if self.moves.suspended(&dir.path) {
            return output;
        }
        if !self.registry.path_matches(&dir) {
            self.degrade(
                "Watched directory no longer resolves to its registered identity; rebuilding.",
                &mut output,
            );
            output.extend(self.inject_overflow());
            return output;
        }
        if event.mask.contains(EventMask::MOVED_FROM) {
            if event.cookie == 0 {
                output.extend(self.moved_out(
                    MoveFrom {
                        path,
                        is_dir,
                        cookie: 0,
                        at: now,
                    },
                    "move has no correlation cookie",
                ));
            } else if let Some(old) = self.moves.remember(MoveFrom {
                path,
                is_dir,
                cookie: event.cookie,
                at: now,
            }) {
                output.extend(self.moved_out(old, "pending rename limit exceeded"));
                self.degrade(
                    "Rename buffer exhausted; event correlation incomplete.",
                    &mut output,
                );
            }
            return output;
        }
        if event.mask.contains(EventMask::MOVED_TO) {
            if let Some(from) = self.moves.take(event.cookie).filter(|_| event.cookie != 0) {
                let mismatch = if from.is_dir {
                    self.registry
                        .identity_at_path(&from.path)
                        .is_some_and(|id| {
                            !self
                                .registry
                                .child_metadata(&path)
                                .is_ok_and(|m| m.is_dir() && (m.dev(), m.ino()) == id)
                        })
                } else {
                    self.baselines.identity(&from.path).is_some_and(|id| {
                        !self
                            .registry
                            .child_metadata(&path)
                            .is_ok_and(|m| m.is_file() && (m.dev(), m.ino()) == id)
                    })
                };
                if mismatch || from.is_dir != is_dir {
                    self.degrade(
                        "Rename target identity uncertain; resetting all watcher baselines.",
                        &mut output,
                    );
                    let mut rec = self.record("rename_uncertain");
                    rec.old_path = Some(from.path);
                    rec.path = Some(path);
                    rec.cookie = Some(event.cookie);
                    output.push(rec);
                    output.extend(self.inject_overflow());
                    return output;
                }
                let source_known = if from.is_dir {
                    self.registry.identity_at_path(&from.path).is_some()
                } else {
                    self.baselines.identity(&from.path).is_some()
                };
                if source_known {
                    if from.is_dir {
                        self.registry.relocate(&mut self.backend, &from.path, &path);
                    }
                    self.baselines.relocate(&from.path, &path);
                    self.writes.discard_prefix(&path, &self.baselines);
                    self.writes.relocate(&from.path, &path);
                } else {
                    // The source may have been created and moved before we got
                    // its first notification; do not remove an already watched
                    // destination while trying to relocate a missing source.
                    self.degrade("Rename source was not registered before the move; earlier events may have been missed.", &mut output);
                    self.register_new(&path, is_dir, now, &mut output);
                }
                let mut rec = self.record("renamed");
                rec.old_path = Some(from.path);
                rec.path = Some(path);
                rec.is_dir = Some(is_dir);
                rec.cookie = Some(event.cookie);
                output.push(rec);
            } else {
                let mut rec = self.record("moved_in");
                rec.path = Some(path.clone());
                rec.is_dir = Some(is_dir);
                rec.cookie = Some(event.cookie);
                output.push(rec);
                self.register_new(&path, is_dir, now, &mut output);
            }
            return output;
        }
        if event.mask.contains(EventMask::CREATE) {
            let mut rec = self.record("created");
            rec.path = Some(path.clone());
            rec.is_dir = Some(is_dir);
            output.push(rec);
            self.register_new(&path, is_dir, now, &mut output);
        }
        if event.mask.contains(EventMask::DELETE) {
            if is_dir {
                self.registry.remove_subtree(&mut self.backend, &path);
                self.baselines.remove_subtree(&path);
            } else {
                self.baselines.remove_path(&path);
            }
            self.writes.discard_prefix(&path, &self.baselines);
            let mut rec = self.record("deleted");
            rec.path = Some(path.clone());
            rec.is_dir = Some(is_dir);
            rec.message=Some("Deletion of a pathname does not prove blocks were reclaimed; use detective open-deleted if needed.".into());
            output.push(rec);
        }
        if event
            .mask
            .intersects(EventMask::MODIFY | EventMask::CLOSE_WRITE | EventMask::ATTRIB)
            && !is_dir
        {
            self.schedule_file(path, now, &mut output);
        }
        output
    }

    fn register_new(&mut self, path: &Path, is_dir: bool, now: Instant, output: &mut Vec<Record>) {
        if is_dir && self.options.recursive {
            let previous = self.registry.count();
            match self.registry.register_subtree(
                &mut self.backend,
                path,
                true,
                self.options.one_file_system,
                &mut self.baselines,
                now,
            ) {
                Ok(warnings) => {
                    if self.registry.count() > previous {
                        output.push(self.message("coverage_warning","A directory was registered after its creation/move; earlier changes in that subtree may have been missed."));
                    }
                    for warning in warnings {
                        self.degrade(&warning, output);
                    }
                }
                Err(err) => self.degrade(
                    &format!(
                        "cannot register {}: {err}; check inotify limits",
                        path.display()
                    ),
                    output,
                ),
            }
        } else if !is_dir && let Ok(meta) = self.registry.child_metadata(path) {
            self.baselines
                .observe_initial(path.to_path_buf(), &meta, now);
        }
    }

    fn schedule_file(&mut self, path: PathBuf, now: Instant, output: &mut Vec<Record>) {
        let id = if let Some(id) = self.baselines.identity(&path) {
            Some(id)
        } else {
            match self.registry.child_metadata(&path) {
                Ok(meta) if meta.is_file() => {
                    self.baselines.observe_initial(path.clone(), &meta, now);
                    Some((meta.dev(), meta.ino()))
                }
                _ => None,
            }
        };
        if let Some(id) = id
            && self
                .writes
                .schedule(
                    id,
                    path,
                    now,
                    Duration::from_millis(self.options.debounce_ms),
                )
                .is_err()
        {
            self.degrade("Debounce buffer exhausted; resetting watcher baselines to avoid stale growth evidence.",output);
            output.extend(self.inject_overflow());
        }
    }
}
