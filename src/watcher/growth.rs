use crate::growth::is_log_candidate;
use std::collections::HashMap;
use std::fs::Metadata;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Instant;
#[cfg(test)]
use std::{fs, io};

pub type Identity = (u64, u64);

struct Sample {
    paths: usize,
    apparent: u64,
    allocated: u64,
    baseline_allocated: u64,
    alerted_allocated: u64,
    baseline_time: Instant,
}

pub struct Baselines {
    by_path: HashMap<PathBuf, Identity>,
    by_inode: HashMap<Identity, Sample>,
}

#[derive(Debug)]
pub struct Observation {
    pub kind: &'static str,
    pub device_id: u64,
    pub inode: u64,
    pub previous_allocated: Option<u64>,
    pub current_allocated: u64,
    pub allocated_delta: Option<i128>,
    pub apparent_delta: Option<i128>,
    pub alert: Option<(u64, f64)>, // monotonic elapsed ms, session-average bytes/hour
}

impl Baselines {
    pub fn new() -> Self {
        Self {
            by_path: HashMap::new(),
            by_inode: HashMap::new(),
        }
    }

    pub fn identity(&self, path: &Path) -> Option<Identity> {
        self.by_path.get(path).copied()
    }

    pub fn path_for(&self, identity: Identity) -> Option<PathBuf> {
        // ponytail: linear only on unlink of a pending write; index aliases if
        // workloads with many hard links make this a measured bottleneck.
        self.by_path
            .iter()
            .find_map(|(path, id)| (*id == identity).then(|| path.clone()))
    }

    pub fn observe_initial(&mut self, path: PathBuf, meta: &Metadata, now: Instant) {
        if !meta.is_file() {
            return;
        }
        let id = (meta.dev(), meta.ino());
        if self.by_path.get(&path) == Some(&id) {
            return;
        }
        self.remove_path(&path);
        self.by_path.insert(path, id);
        let sample = self.by_inode.entry(id).or_insert_with(|| {
            let allocated = meta.blocks().saturating_mul(512);
            Sample {
                paths: 0,
                apparent: meta.len(),
                allocated,
                baseline_allocated: allocated,
                alerted_allocated: allocated,
                baseline_time: now,
            }
        });
        sample.paths = sample.paths.saturating_add(1);
    }

    #[cfg(test)]
    pub fn refresh(
        &mut self,
        path: &Path,
        now: Instant,
        min_growth: u64,
        logs_only: bool,
    ) -> io::Result<Option<Observation>> {
        let meta = match fs::symlink_metadata(path) {
            Ok(meta) if meta.is_file() => meta,
            Ok(_) => return Ok(None),
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        };
        Ok(self.refresh_from(path, &meta, now, min_growth, logs_only))
    }

    pub fn refresh_from(
        &mut self,
        path: &Path,
        meta: &Metadata,
        now: Instant,
        min_growth: u64,
        logs_only: bool,
    ) -> Option<Observation> {
        if !meta.is_file() {
            return None;
        }
        let id = (meta.dev(), meta.ino());
        let original = self.by_path.get(path).copied();
        if original.is_some_and(|old| old != id) {
            self.remove_path(path);
        }
        if !self.by_inode.contains_key(&id) {
            self.observe_initial(path.to_path_buf(), meta, now);
            return Some(Observation {
                kind: if original.is_some() {
                    "replaced"
                } else {
                    "observed"
                },
                device_id: id.0,
                inode: id.1,
                previous_allocated: None,
                current_allocated: meta.blocks().saturating_mul(512),
                allocated_delta: None,
                apparent_delta: None,
                alert: None,
            });
        }
        if original != Some(id) {
            self.observe_initial(path.to_path_buf(), meta, now);
        }
        let sample = self.by_inode.get_mut(&id).expect("identity checked");
        let current = meta.blocks().saturating_mul(512);
        let allocated_delta = i128::from(current) - i128::from(sample.allocated);
        let apparent_delta = i128::from(meta.len()) - i128::from(sample.apparent);
        let previous = sample.allocated;
        let kind = if allocated_delta < 0 || apparent_delta < 0 {
            "shrunk"
        } else {
            "modified"
        };
        sample.allocated = current;
        sample.apparent = meta.len();
        if kind == "shrunk" {
            sample.baseline_allocated = current;
            sample.alerted_allocated = current;
            sample.baseline_time = now;
        }
        let alert = if kind != "shrunk"
            && allocated_delta > 0
            && (!logs_only || is_log_candidate(path))
            && current.saturating_sub(sample.alerted_allocated) >= min_growth
        {
            sample.alerted_allocated = current;
            let elapsed = now.duration_since(sample.baseline_time);
            let rate = if elapsed.is_zero() {
                0.0
            } else {
                (current.saturating_sub(sample.baseline_allocated)) as f64 * 3600.0
                    / elapsed.as_secs_f64()
            };
            Some((u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX), rate))
        } else {
            None
        };
        Some(Observation {
            kind,
            device_id: id.0,
            inode: id.1,
            previous_allocated: Some(previous),
            current_allocated: current,
            allocated_delta: Some(allocated_delta),
            apparent_delta: Some(apparent_delta),
            alert,
        })
    }

    pub fn remove_path(&mut self, path: &Path) {
        if let Some(id) = self.by_path.remove(path)
            && let Some(sample) = self.by_inode.get_mut(&id)
        {
            sample.paths = sample.paths.saturating_sub(1);
            if sample.paths == 0 {
                self.by_inode.remove(&id);
            }
        }
    }

    pub fn remove_subtree(&mut self, prefix: &Path) {
        let paths: Vec<_> = self
            .by_path
            .keys()
            .filter(|p| p.starts_with(prefix))
            .cloned()
            .collect();
        for path in paths {
            self.remove_path(&path);
        }
    }

    pub fn relocate(&mut self, old: &Path, new: &Path) {
        // A rename may replace a pre-existing destination; its inode must not
        // keep a stale path reference after the source takes that pathname.
        self.remove_subtree(new);
        let paths: Vec<_> = self
            .by_path
            .keys()
            .filter_map(|p| {
                p.strip_prefix(old)
                    .ok()
                    .map(|suffix| (p.clone(), new.join(suffix)))
            })
            .collect();
        for (old_path, new_path) in paths {
            if let Some(id) = self.by_path.remove(&old_path) {
                self.by_path.insert(new_path, id);
            }
        }
    }

    pub fn clear(&mut self) {
        self.by_path.clear();
        self.by_inode.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::Baselines;
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::time::{Duration, Instant};

    #[test]
    fn thresholds_shrinks_and_hardlinks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("x.log");
        fs::write(&path, vec![0; 4096]).unwrap();
        let alias = dir.path().join("other.log");
        fs::hard_link(&path, &alias).unwrap();
        let start = Instant::now();
        let mut baseline = Baselines::new();
        baseline.observe_initial(path.clone(), &fs::metadata(&path).unwrap(), start);
        baseline.observe_initial(alias.clone(), &fs::metadata(&alias).unwrap(), start);
        assert_eq!(baseline.identity(&path), baseline.identity(&alias));
        let now = start + Duration::from_secs(2);
        OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(&vec![1; 4096])
            .unwrap();
        let growth = baseline.refresh(&alias, now, 4096, false).unwrap().unwrap();
        assert_eq!(growth.allocated_delta, Some(4096));
        assert!(growth.alert.is_some());
        assert!(
            baseline
                .refresh(&path, now, 4096, false)
                .unwrap()
                .unwrap()
                .alert
                .is_none()
        );
        let second = start + Duration::from_secs(3);
        fs::write(&path, b"x").unwrap();
        let shrink = baseline
            .refresh(&path, second, 4096, false)
            .unwrap()
            .unwrap();
        assert_eq!(shrink.kind, "shrunk");
        assert!(shrink.alert.is_none());
    }
}
