use super::growth::{Baselines, Identity};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const MAX_PENDING: usize = 8192;
pub const MOVE_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone)]
pub struct MoveFrom {
    pub path: PathBuf,
    pub is_dir: bool,
    pub cookie: u32,
    pub at: Instant,
}

pub struct Moves {
    pending: HashMap<u32, MoveFrom>,
}

impl Moves {
    pub fn new() -> Self {
        Self {
            pending: HashMap::new(),
        }
    }
    pub fn remember(&mut self, item: MoveFrom) -> Option<MoveFrom> {
        let displaced =
            if self.pending.len() >= MAX_PENDING && !self.pending.contains_key(&item.cookie) {
                let oldest = self
                    .pending
                    .iter()
                    .min_by_key(|(_, v)| v.at)
                    .map(|(&key, _)| key);
                oldest.and_then(|key| self.pending.remove(&key))
            } else {
                None
            };
        self.pending.insert(item.cookie, item);
        displaced
    }
    pub fn take(&mut self, cookie: u32) -> Option<MoveFrom> {
        self.pending.remove(&cookie)
    }
    pub fn take_reused_path(&mut self, path: &Path, incoming_cookie: u32) -> Option<MoveFrom> {
        let key = self.pending.iter().find_map(|(&cookie, from)| {
            (from.path == path && cookie != incoming_cookie).then_some(cookie)
        })?;
        self.pending.remove(&key)
    }
    pub fn suspended(&self, path: &Path) -> bool {
        self.pending
            .values()
            .any(|from| from.is_dir && path.starts_with(&from.path))
    }
    pub fn expire(&mut self, now: Instant) -> Vec<MoveFrom> {
        let keys: Vec<_> = self
            .pending
            .iter()
            .filter(|(_, v)| now.duration_since(v.at) >= MOVE_TIMEOUT)
            .map(|(&key, _)| key)
            .collect();
        let mut expired: Vec<_> = keys
            .into_iter()
            .filter_map(|key| self.pending.remove(&key))
            .collect();
        expired.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        expired
    }
    pub fn next_deadline(&self) -> Option<Instant> {
        self.pending
            .values()
            .map(|item| item.at + MOVE_TIMEOUT)
            .min()
    }
    pub fn all(&mut self) -> Vec<MoveFrom> {
        let mut values: Vec<_> = self.pending.drain().map(|(_, v)| v).collect();
        values.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        values
    }
    pub fn clear(&mut self) {
        self.pending.clear();
    }
}

struct PendingWrite {
    path: PathBuf,
    deadline: Instant,
}
pub struct PendingWrites {
    pending: HashMap<Identity, PendingWrite>,
}
impl PendingWrites {
    pub fn new() -> Self {
        Self {
            pending: HashMap::new(),
        }
    }
    pub fn schedule(
        &mut self,
        id: Identity,
        path: PathBuf,
        now: Instant,
        delay: Duration,
    ) -> Result<(), ()> {
        if let Some(item) = self.pending.get_mut(&id) {
            item.path = path;
            return Ok(());
        }
        if self.pending.len() >= MAX_PENDING {
            return Err(());
        }
        self.pending.insert(
            id,
            PendingWrite {
                path,
                deadline: now + delay,
            },
        );
        Ok(())
    }
    pub fn due(&mut self, now: Instant) -> Vec<PathBuf> {
        let keys: Vec<_> = self
            .pending
            .iter()
            .filter(|(_, v)| v.deadline <= now)
            .map(|(&key, _)| key)
            .collect();
        self.take_keys(keys)
    }
    pub fn all(&mut self) -> Vec<PathBuf> {
        self.take_keys(self.pending.keys().copied().collect())
    }
    fn take_keys(&mut self, keys: Vec<Identity>) -> Vec<PathBuf> {
        let mut paths: Vec<_> = keys
            .into_iter()
            .filter_map(|key| self.pending.remove(&key).map(|v| v.path))
            .collect();
        paths.sort_unstable();
        paths
    }
    pub fn relocate(&mut self, old: &Path, new: &Path) {
        for value in self.pending.values_mut() {
            if let Ok(suffix) = value.path.strip_prefix(old) {
                value.path = new.join(suffix);
            }
        }
    }
    pub fn discard_prefix(&mut self, root: &Path, baselines: &Baselines) {
        self.pending.retain(|id, write| {
            if write.path.starts_with(root) {
                if let Some(survivor) = baselines.path_for(*id) {
                    write.path = survivor;
                } else {
                    return false;
                }
            }
            true
        });
    }
    pub fn next_deadline(&self) -> Option<Instant> {
        self.pending.values().map(|v| v.deadline).min()
    }
    pub fn clear(&mut self) {
        self.pending.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::{MOVE_TIMEOUT, MoveFrom, Moves, PendingWrites};
    use std::path::PathBuf;
    use std::time::{Duration, Instant};
    #[test]
    fn correlates_nonconsecutive_cookies_and_expires() {
        let now = Instant::now();
        let mut moves = Moves::new();
        moves.remember(MoveFrom {
            path: PathBuf::from("/root/a"),
            is_dir: true,
            cookie: 11,
            at: now,
        });
        moves.remember(MoveFrom {
            path: PathBuf::from("/root/b"),
            is_dir: false,
            cookie: 22,
            at: now,
        });
        assert!(moves.suspended(std::path::Path::new("/root/a/child")));
        assert_eq!(moves.take(11).unwrap().path, PathBuf::from("/root/a"));
        assert_eq!(moves.expire(now + MOVE_TIMEOUT).len(), 1);
    }
    #[test]
    fn coalesces_writes_per_identity_and_moves_path() {
        let now = Instant::now();
        let mut writes = PendingWrites::new();
        writes
            .schedule(
                (1, 2),
                PathBuf::from("/root/a"),
                now,
                Duration::from_millis(100),
            )
            .unwrap();
        writes
            .schedule(
                (1, 2),
                PathBuf::from("/root/a"),
                now,
                Duration::from_millis(100),
            )
            .unwrap();
        writes.relocate(
            std::path::Path::new("/root/a"),
            std::path::Path::new("/root/b"),
        );
        assert!(writes.due(now + Duration::from_millis(99)).is_empty());
        assert_eq!(
            writes.due(now + Duration::from_millis(100)),
            vec![PathBuf::from("/root/b")]
        );
    }
}
