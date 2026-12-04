# Disk Space Detective

Linux-native, metadata-only disk investigation tool. Scanning, process inspection, history queries, growth analysis, suggestions and foreground live monitoring are diagnostic. Only `snapshot` writes persistent state, to DiskSentry's SQLite history database. No command deletes files or stops processes.

## Build and quick start

Requires Linux, stable Rust with Edition 2024 support, Cargo and a C compiler (the bundled SQLite dependency builds C code). On Fedora, install `rust`, `cargo` and `gcc`; `rustfmt` and `clippy` are needed for the quality checks. On other Linux distributions, install equivalent packages. No external SQLite service or running daemon is needed. The Fedora-built release binary is dynamically linked to glibc, libm and libgcc_s; rebuild on the target Linux distribution for its runtime ABI.

```
cargo build --release
target/release/detective --version
target/release/detective scan /path --top 10
target/release/detective snapshot /path
target/release/detective history /path
target/release/detective growth /path
target/release/detective open-deleted --top 10
target/release/detective suggest /path --min-size 100MB
target/release/detective watch /path --duration-secs 10 --jsonl
```

The executable is `target/release/detective`. Run `detective --help` or `<command> --help` for required arguments, units and defaults. Build validation: `cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `cargo build --release`. The commands do not require root; `/proc` permissions can limit system-wide visibility.

## Command reference and exit behavior

| Command | Purpose | Persistent writes |
| --- | --- | --- |
| `scan PATH` | Rank allocated/apparent file and directory usage | No |
| `open-deleted` | Investigate accessible deleted-but-open file descriptors | No |
| `snapshot PATH` | Save scanner metadata to SQLite; return a snapshot ID | Yes, DiskSentry DB only |
| `history PATH` | List previous snapshots, newest first | No; absent DB stays absent |
| `growth PATH` | Compare compatible snapshots and log growth | No |
| `suggest PATH` | Rank read-only investigation suggestions | No |
| `watch PATH` | Stream inotify events and observed allocated-byte growth | No |

Success is exit 0, including partial scans: inspect `errors`/`complete`/`scan_complete`, or skipped-process counts, and stderr warnings before treating results as comprehensive. Invalid clap arguments exit 2; operational failures (unreadable root, invalid DB, incompatible snapshots, lost watch root) exit 1. A downstream reader closing stdout early is treated as a successful early exit, without panic output. Human/JSON results go only to stdout; diagnostics go to stderr. Existing JSON commands emit one document with raw integer byte values and UTC `timestamp_utc` strings (ISO 8601 with millisecond precision, e.g. `2026-12-02T18:42:22.400Z`); `watch --jsonl` instead emits independent UTC RFC3339 records (variable fractional-second precision). Optional values use `null`. Existing rankings use deterministic tie-breaking. Text uses IEC KiB/MiB/GiB/TiB; size arguments accept decimal KB/MB/GB/TB and binary KiB/MiB/GiB/TiB. `history --limit` accepts 1–10000.

## Troubleshooting

- `growth` reports missing history: take two `snapshot PATH` samples using the same `--one-file-system` setting and `--db` location, separated in time. `history` and `growth` never create a missing DB.
- Permission warnings or partial results: try a root you can read, or investigate OS `/proc` permission/hidepid settings. No command elevates privileges automatically. A partial scan is not proof that a missing file was deleted.
- SQLite schema/corruption errors: check `--db`, preserve/back up the file, and do not overwrite it with a new database. Unsupported versions are intentionally refused.
- `cargo`/SQLite build errors: check the stable Rust toolchain and installed C compiler; `rusqlite` bundles SQLite, not a server.
- Disk usage differs from a filesystem-wide free-space reading: these totals exclude directory inode blocks, symlinks, special files and unseen paths, deduplicate hard links, and do not add system-wide deleted-open findings to scanned-root totals.
- `watch` reports partial coverage: check `/proc/sys/fs/inotify/max_user_watches`, `/proc/sys/fs/inotify/max_user_instances`, and `/proc/sys/fs/inotify/max_queued_events`. The tool does not change these settings. Some inotify filesystems, permissions, or exhausted descriptors prevent full monitoring; watch-root failure is fatal.

## Filesystem scan

```
detective scan /path --top 20
detective scan /path --min-size 100MB
detective scan /path --apparent-size
detective scan /path --one-file-system
detective scan /path --json
```

`--top` defaults to 10. `--min-size` accepts bytes, decimal KB/MB/GB/TB, and binary KiB/MiB/GiB/TiB. Rankings and minimum size use allocated bytes by default; `--apparent-size` switches them to apparent bytes. Totals always include both measures and are unaffected by ranking filters. JSON contains `root`, `apparent_bytes`, `allocated_bytes`, `file_count`, `directory_count`, `errors`, `files`, and `directories`; ranked entries have `path`, `apparent_bytes`, `allocated_bytes`. Diagnostics go to stderr.

Only regular-file data contributes to totals: directory inode blocks, special files, and symlinks are excluded. Hard-linked file names each count as a file entry, but file data is charged once, to the first name visited in sorted depth-first traversal and its ancestors. The root directory is not listed in the directory ranking. Paths are preserved as `PathBuf` internally; JSON and text render non-UTF-8 bytes lossily. A missing or unsupported root fails; individual unreadable/vanished descendants are reported in `errors`, and scanning continues. Mount filtering uses device IDs, not a snapshot of mount topology. Scans of changing trees are best-effort, not atomic. Results currently retain all file and directory entries in memory before ranking.

The scanner opens each root component with Linux `O_PATH | O_NOFOLLOW` and visits children relative to verified directory descriptors, not by reopening previously checked absolute child names. Directory entries are read through those descriptors; deep scans cap retained ancestor descriptors and verify reopened inode identity. Symlinked root ancestors are rejected. If a directory moves after opening, names and totals can still describe different instants; a scan is never an atomic snapshot.

## Deleted files still open

```
detective open-deleted
detective open-deleted --top 20 --min-size 100MB
detective open-deleted --pid 1234 --json
```

The command reads `/proc/<pid>/fd`, follows the descriptor link for metadata, and reports only regular files with zero inode links (`nlink == 0`). A target ending in `(deleted)` is not evidence by itself. Known memfd, `/dev/shm`, System V shared-memory and `/dev/zero` targets are excluded. It reads `/proc/<pid>/comm` for process names; no file contents or full command lines are read. It needs no privilege escalation and never changes process state. An inaccessible process or descriptor is counted and warned about; an invalid PID returns an error. Processes or FDs that vanish while inspecting are counted separately as races.

Unique `(device_id, inode)` pairs each contribute their allocated-block estimate once; each descriptor still appears in `references` with `pid`, `process_name`, `fd` and `last_known_path`. Totals (`unique_file_count`, `descriptor_reference_count`, `process_count`, `total_allocated_bytes`, `total_apparent_bytes`) describe all discovered files before `--top` and `--min-size` filter the displayed `files` list. JSON includes those totals, per-file `device_id`, `inode`, `link_count`, `apparent_bytes`, `allocated_bytes`, all owners, skipped/raced counts and `errors`. Paths are lossy UTF-8 in JSON but preserved internally. Diagnostic text goes to stderr.

Allocated bytes are `st_blocks * 512`, not a guarantee of space recoverable on a particular filesystem. Path-based anonymous-object exclusions do not classify every tmpfs or other virtual filesystem and may exclude a disk filesystem mounted at `/dev/shm`. Inode reuse and descriptor replacement can race inspection; independently observed sizes of the same inode are combined using maxima. Visibility is limited by `/proc` permissions and mount options; results are not a complete system-wide snapshot. Releasing the final reference may reclaim space, but the tool never closes or truncates anything.

## Usage history and growth

```
detective snapshot /path [--one-file-system] [--db /path/to/history.db] [--json]
detective history /path [--limit 20] [--db /path/to/history.db] [--json]
detective growth /path [--top 20] [--min-growth 100MB] [--logs-only] [--min-rate 50MB/h] [--from-id 1 --to-id 5] [--db /path/to/history.db] [--json]
```

`snapshot` records a UTC millisecond timestamp (at scan start), total file-data usage, directory aggregates, uniquely attributed regular-file metadata, errors, and the `--one-file-system` setting. A snapshot with any scan errors is marked incomplete. `history` lists newest first and compares each snapshot with the previous snapshot using the same setting. `growth` uses the latest snapshot and its previous compatible snapshot unless both IDs are supplied. Incompatible settings, wrong-root IDs, and non-positive time intervals cause errors. Two snapshots are required. All three commands support JSON; diagnostics go to stderr. `--min-growth` filters by absolute allocated-byte change; `--top` limits each list. Summary totals remain unfiltered. `--min-rate` is allocated bytes per hour (decimal or binary size suffix followed by `/h`), default `50MB/h`. Rapid logs must have matched, positive historical growth; newly discovered or replaced logs do not qualify. `--logs-only` suppresses ordinary file and directory change lists, not totals.

The database defaults to `$XDG_STATE_HOME/disksentry/history.db` when XDG_STATE_HOME is absolute, otherwise `~/.local/state/disksentry/history.db`. `--db` overrides it; one database holds all roots. The DB file is created with mode 0600 and a newly created immediate parent directory with 0700. If it lies within the scanned root, the scanner excludes the DB and exact `-journal`, `-wal`, `-shm` paths, including from totals; the state directory itself remains counted as a directory. To avoid this directory-count effect, keep the DB outside the monitored root. A hard link to the DB under a second name is not automatically excluded. No application file contents are stored; absolute roots and relative names are stored as raw Unix path bytes (SQLite BLOB), so non-UTF-8 paths survive storage even though JSON renders them lossily.

An incompatible existing database is refused without changing its permissions. Read-only history access will not create missing WAL/SHM sidecars: it refuses a WAL-mode database unless both sidecars already exist. When a writer is active with existing sidecars, SQLite may still use their shared-memory coordination; do not interpret “read-only” as a guarantee that sidecar metadata is byte-for-byte unchanged. Run a SQLite checkpoint using the owning application's supported procedure if a closed WAL-mode DB must be queried without sidecars. Symlinked monitored-root ancestors are rejected for scans and snapshots; database paths in directories subject to hostile concurrent renaming remain a separate TOCTOU risk.

Schema version 1 (`PRAGMA user_version`) uses `monitored_roots` (path and settings), `snapshots`, `file_entries`, `directory_entries`, and `scan_errors`, with foreign keys and indexes. All rows for one snapshot are committed in a single transaction. Signed SQLite INTEGER overflow is rejected, not wrapped. Existing unsupported/unversioned nonempty/corrupt databases fail rather than being overwritten. Future schema changes require a reviewed, transactional migration with a backup; no automatic migration exists yet.

Comparison matches unique charged file entries by `(device_id, inode)` before considering paths. A changed path with a single link is reported as a likely rename; if either snapshot has multiple links, it is an attribution change, not a confident rename. Different identity at the same name is a replacement, not an established write rate; if the old inode also appears at a new path, the replacement's per-file byte delta is `null`, not a second attribution of those bytes. Files absent from an incomplete scan are `uncertain_missing` (no assigned file-level reduction); incomplete directory aggregates are `uncertain_change`. Observed total deltas are still displayed with an explicit incomplete-scan warning. Signed average rates are `allocated_delta * 3,600,000 / elapsed_milliseconds`; these are interval averages, not instantaneous rates. Filesystem inode reuse across widely separated snapshots can masquerade as continuity; this metadata-only approach cannot prove identity forever.

The log heuristic recognizes `.log`, `.log.N`, `.log.N.gz/.xz/.zst`, conventional names (`syslog`, `messages`, `kern.log`, `secure`), and selected names (`auth`, `daemon`, `mail`, `user`) in a `log` directory. Location alone never classifies every file as a log. The heuristic reads filenames only, not contents. Every snapshot retains one SQLite row per uniquely attributed file and each ranked directory; scans and two-snapshot comparisons keep those entries in memory. Retention/compaction is not implemented.

## Read-only cleanup advisor

```
detective suggest /path
detective suggest /path --top 20 --min-size 100MB
detective suggest /path --db /path/to/history.db --one-file-system --json
```

`suggest` reuses the Phase 1 scanner, the Phase 2 `/proc` inspector (once), and, when present, two compatible Phase 3 snapshots. It does not create a database or snapshot. Its default `--min-size` is 100MB allocated and `--top` is 10; `--top` independently limits filesystem candidates and separate deleted-open findings. The report's `candidate_count` and `deleted_open_count` count qualifying entries before `--top`. `--one-file-system` must match historical snapshot settings for growth evidence. A missing, unreadable, incompatible or insufficient history database results in size/location-only advice with a warning. The SQLite history file is opened read-only; its exact database/journal/WAL/SHM paths are excluded from the scan, even if the database is inside the requested root. A hard link to the DB at another name can still contribute to scan totals, but it is suppressed as a recommendation and flagged.

Categories are recognized caches (only absolute `$HOME/.cache` or `$XDG_CACHE_HOME`, not an arbitrary directory named `cache`), temporary-looking filenames (especially under `/tmp` and `/var/tmp`), archives, backups, logs (the Phase 3 filename heuristic), large ordinary files and large directories. Cache suggestions require review of an application's supported cache procedure, never clearing a whole cache tree blindly. A `.tmp` name does not prove a file is unused; an archive or backup may be essential; a log may still be in use. Protected `/etc`, `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/boot`, `/proc`, `/sys`, and `/dev` are matched by normalized path components, not substrings. Database/key-like names, backups, logs and protected locations are High risk. Recognized nonprotected caches are Medium risk; other files are Unknown. Low risk is intentionally not assigned without stronger disposal evidence. Confidence (`limited`, `moderate`, `strong`) describes classification/history evidence, not deletion safety. No timestamp alone establishes activity or disuse.

The bounded 0–100 score is an investigation priority, not a cleanup-safety probability. Base points by category: cache 55, temporary-looking file 36, archive 34, backup 22, log 27, large file 24, directory 20. Observed allocated size adds 0/3/8/13/18 points at thresholds 1 MiB, 16 MiB, 100 MiB, 1 GiB. Verified positive matched *file* growth adds 8; missing or stale history adds zero. Directory snapshots lack identity/content continuity, so even equal current and historical directory totals never earn a verified growth bonus. Risk caps the result: High 25, Unknown 65, Medium 85, Low 90. Each JSON/text recommendation includes `score_factors`, reasons, manual next steps, warnings and its separate risk/confidence. Equal scores sort by observed allocated size descending, then raw path ascending. Historical rates are signed interval averages; a new/replaced file is not labeled rapidly growing. Current files must match the last snapshot's inode, path and allocated size to receive a growth bonus. Incomplete snapshots or changed files carry uncertainty warnings.

Directory sizes include descendant files; overlapping directory candidates are suppressed, and listed files identify their containing directory with `overlaps_with`. Never sum candidate or deleted-open sizes as a recoverable-space total. Hard-linked file data is charged once by the scanner; a surviving link may still retain its blocks. Allocated blocks are metadata estimates affected by sparse files, shared extents/reflinks, snapshots and races. Deleted-open results are separately labeled `system_wide_unattributed`: `/proc` does not prove they belong to the scanned root or even its filesystem. Every owner PID and FD remains visible; permission restrictions are warned about. Releasing the final reference may reclaim space, but restarting or stopping a service is not automatically safe.

The advisor never deletes, truncates, rotates, restarts, terminates, clears caches, runs arbitrary commands, or changes history. Its output is advice for investigation and application-supported maintenance, not permission to remove files. JSON has raw byte numbers, deterministic ordering and the established lossy display policy for non-UTF-8 paths.

## Live filesystem monitoring (Linux inotify)

```
detective watch /path
detective watch /path --no-recursive
detective watch /path --min-growth 10MiB --logs-only
detective watch /path --debounce-ms 500 --one-file-system
detective watch /path --jsonl --duration-secs 10
```

`watch` accepts an existing real directory (not a file or symlink). It is recursive by default and registers one inotify watch per eligible directory, including newly discovered and moved-in descendants. `--no-recursive` watches only direct children of the root. `--one-file-system` skips subdirectories with a different `st_dev`, as in `scan`; it cannot distinguish all bind mounts on the same device. Neither file contents nor unrelated user files are read or modified. The watcher keeps metadata and inode baselines in memory, not SQLite: use explicit `snapshot` and `growth` commands for history across executions. There is no background daemon.

Default `--min-growth` is 10MiB of allocated blocks (`st_blocks * 512`); `--min-growth 0` reports each observed positive allocation increase. Other supported size units match `scan`. Each eligible alert requires a positive allocated-byte change since the last observation AND at least the threshold in additional allocated bytes since the last alert (or initial baseline). Unchanged notifications never trigger duplicate alerts. Truncation resets the baseline; new/replaced files start at their first observed metadata size, not an invented zero. Shared hard-linked names share a device/inode baseline and do not generate independent growth alerts for the same allocation; a pending refresh follows a surviving known link when its originally observed name is removed. `--logs-only` limits *growth alerts*, not ordinary create/modify/delete/move events or warnings; it uses the same filename heuristic as `growth`. `average_rate_bytes_per_hour` is positive allocated growth since the current in-memory baseline divided by monotonic session observation time, not a precise instantaneous write rate. `allocated_growth_bytes` and `apparent_growth_bytes` are signed changes since the previous metadata refresh, not total reclaimable space. Deleting a name may leave an inode open: use `detective open-deleted` separately. Alerts advise investigation and supported log rotation, never automatic truncation or deletion.

`--debounce-ms` defaults to 500 (range 0–60000). MODIFY/CLOSE_WRITE/ATTRIB notifications for the same device/inode coalesce into one metadata refresh per debounce window; this is not a count of writes. The pending buffer is bounded and triggers an explicit baseline-reset recovery if exhausted. If a file was created and fully written before its create event was handled, the watcher may only baseline its final size and cannot reconstruct those writes. For short-lived files, metadata may already be unavailable. Nonzero move cookies are correlated across read batches, with unmatched moves reported after two seconds or on shutdown. Renamed subtree paths and watches are updated; if a moved-out pathname is reused before move correlation finishes, the old watch is removed, the replacement is registered, and correlation is reported as uncertain. Unknown/ambiguous identities cause a coverage warning and rediscovery/recovery rather than trusted stale growth.

Human-readable records show time, event type, path, changes and coverage state. Control characters in watched paths and messages are escaped in terminal output. `--jsonl` streams one independently parseable JSON object per stdout line; it never writes a banner there. Operational warnings also go to stderr. All records have `type`, UTC RFC3339 `timestamp`, `path`, `old_path`, `is_dir`, `device_id`, `inode`, `previous_allocated_bytes`, `current_allocated_bytes`, `allocated_growth_bytes`, `apparent_growth_bytes`, `elapsed_ms`, `average_rate_bytes_per_hour`, `cookie`, `coverage`, `coverage_complete`, `watch_count`, and `message`; inapplicable fields are `null`. `path` and `old_path` remain raw `PathBuf` values in memory and are displayed lossily when serialized to JSON. Example (abbreviated, omitting null fields):

```
{"type":"growth_alert","timestamp":"2026-12-03T08:30:43Z","path":"/var/log/server.log","allocated_growth_bytes":8192,"coverage":"active","coverage_complete":true}
```

Coverage states: `active` means the current known eligible directory watches are registered, **not** that every historical notification was received; `degraded` means known registration/refresh gaps, `recovering` means the instance is being rebuilt, `stopped` means the session ended. Initial directory traversal and new-directory registration have unavoidable notification gaps; warnings identify them even if current coverage is `active`. On `IN_Q_OVERFLOW`, the watcher emits `queue_overflow` and `recovering`, discards pending renames/writes and growth baselines, replaces the inotify instance, re-registers directories, and emits `recovered` (or `recovery_failed` and exits). Recovery itself has another gap: no event continuity is promised. Watch limits, permission errors, disappearing paths and races can make coverage partial. inotify does not report every remote/network-filesystem, memory-mapped, or rapid intermediate change. Directory discovery and file metadata use verified root-relative descriptors; watch registration uses a trusted `/proc/self/fd/N/.` reference with `IN_DONT_FOLLOW | IN_ONLYDIR`. Event paths are checked against registered directory identities, and uncertainty triggers recovery instead of a trusted growth alert. Notifications are asynchronous, however: a rename or path replacement after checking identity can still make a displayed pathname stale. Do not use event paths as a security boundary or assume a fully race-free filesystem snapshot.

Without a duration the foreground process runs until SIGINT/Ctrl+C, SIGTERM, a closed output stream, or a fatal watch error. `--duration-secs` accepts 1–86400; reaching the bound or receiving SIGINT/SIGTERM flushes pending metadata refreshes, releases inotify resources, emits `stopped`, and exits 0. Partial coverage alone emits warnings but does not force an error exit. Root disappearance or recovery failure exits 1; invalid arguments exit 2. Large trees consume one kernel watch per directory and in-memory entries per observed file; sustained high event rates can overflow the kernel queue. The watcher polls in readiness mode rather than rescanning the tree on a timer.

## Security model and release readiness

DiskSentry is a metadata-only, unprivileged diagnostic tool. It expects untrusted filenames, symlinks, concurrent renames/deletions, changing permissions and mounts, disappearing processes, malformed history databases, inotify loss and resource limits. Descriptor-relative scanning and watching reject symlinked root ancestors and avoid following untrusted child symlinks; inode and device checks mark known uncertainty. Scans, `/proc` inspection and live events are observations at different instants, not a transactional filesystem snapshot. It does not guarantee detection of remote changes with no inotify notification, resist a compromised kernel or privileged attacker, or prove that allocated bytes can be reclaimed. Same-device bind mounts are included even with `--one-file-system`; a controlled user/mount-namespace test confirmed this policy and exclusion of a different-device tmpfs mount.

The current version remains `0.1.0`. Release decision: NO-GO for v1.0; the draft PR is for review and further hardening, not a release candidate. The SQLite connection still opens a pathname separately from its validated descriptor. Under hostile concurrent path replacement it could initialize/write to a different database before the later identity check rejects the operation. Fix this by binding SQLite access to a verified object or a securely held directory and test the race before release. Then review active-WAL shared-memory coordination, safely test actual kernel inotify overflow/watch limits, and run a dependency advisory audit; these have not been fully validated. No automatic cleanup, scheduled snapshots, background service or migration is provided. A future source release should include `Cargo.toml`, `Cargo.lock`, `src/`, `tests/`, `scripts/benchmark.py`, `.gitignore`, `README.md`, `handover.md` and `LICENSE`; exclude `target/`, runtime SQLite databases and their sidecars, logs, secrets and benchmark fixtures. Validate with `cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` and `cargo build --release`. The benchmark script accepts an explicit scratch `--fixture` and `--output`; single-run timings are not performance guarantees.