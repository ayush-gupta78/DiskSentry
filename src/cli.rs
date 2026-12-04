use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "detective",
    version,
    about = "Investigate Linux filesystem usage",
    long_about = "Metadata-only disk investigation. scan, open-deleted, history, growth, suggest and watch are diagnostic; snapshot explicitly writes to DiskSentry's SQLite history database. Partial scans remain usable and emit warnings."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Scan regular-file usage and rank files and recursive directories (read-only).
    Scan {
        #[arg(help = "Existing regular file or directory to scan")]
        path: PathBuf,
        #[arg(long, default_value_t = 10, value_parser = parse_top, help = "Maximum ranked entries per list")]
        top: usize,
        #[arg(long, value_parser = parse_size, default_value = "0", help = "Minimum ranked size: B, KB/MB/GB/TB (decimal) or KiB/MiB/GiB/TiB (IEC)")]
        min_size: u64,
        #[arg(
            long,
            help = "Rank/filter by apparent bytes rather than allocated bytes"
        )]
        apparent_size: bool,
        #[arg(long, help = "Do not cross device-ID boundaries")]
        one_file_system: bool,
        #[arg(long, help = "Emit one JSON document; diagnostics go to stderr")]
        json: bool,
    },
    /// Inspect accessible process descriptors for unlinked regular files (read-only).
    OpenDeleted {
        #[arg(long, default_value_t = 10, value_parser = parse_top, help = "Maximum deleted-file entries")]
        top: usize,
        #[arg(long, value_parser = parse_size, default_value = "0", help = "Minimum allocated bytes: B, KB/MB/GB/TB or KiB/MiB/GiB/TiB")]
        min_size: u64,
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..), help = "Inspect only this positive PID")]
        pid: Option<u32>,
        #[arg(long, help = "Emit one JSON document; diagnostics go to stderr")]
        json: bool,
    },
    /// Persist a metadata snapshot in DiskSentry's private SQLite history database.
    Snapshot {
        #[arg(help = "Existing regular file or directory to snapshot")]
        path: PathBuf,
        #[arg(
            long,
            help = "History DB (default: XDG_STATE_HOME/disksentry/history.db or ~/.local/state/disksentry/history.db)"
        )]
        db: Option<PathBuf>,
        #[arg(
            long,
            help = "Do not cross device-ID boundaries; history settings must match"
        )]
        one_file_system: bool,
        #[arg(long, help = "Emit one JSON document; diagnostics go to stderr")]
        json: bool,
    },
    /// List recorded snapshots for a root (read-only; does not create a DB).
    History {
        #[arg(help = "Previously monitored root")]
        path: PathBuf,
        #[arg(long, default_value_t = 20, value_parser = parse_limit, help = "Maximum snapshots to list (1–10000)")]
        limit: usize,
        #[arg(
            long,
            help = "Existing history DB (read-only; history does not create it)"
        )]
        db: Option<PathBuf>,
        #[arg(long, help = "Emit one JSON document; diagnostics go to stderr")]
        json: bool,
    },
    /// Compare compatible snapshots and identify observed growth (read-only).
    Growth {
        #[arg(help = "Previously monitored root with two compatible snapshots")]
        path: PathBuf,
        #[arg(long, default_value_t = 10, value_parser = parse_top, help = "Maximum file/directory changes per list")]
        top: usize,
        #[arg(long, value_parser = parse_size, default_value = "0", help = "Minimum absolute growth: B, KB/MB/GB/TB or KiB/MiB/GiB/TiB")]
        min_growth: u64,
        #[arg(long, help = "Show only matched rapid-growth logs")]
        logs_only: bool,
        #[arg(long, value_parser = parse_rate, default_value = "50MB/h", help = "Minimum positive log growth rate, e.g. 50MB/h or 2MiB/h")]
        min_rate: u64,
        #[arg(long, requires = "to_id", help = "Older snapshot ID (requires --to-id)", value_parser = clap::value_parser!(i64).range(1..))]
        from_id: Option<i64>,
        #[arg(long, requires = "from_id", help = "Newer snapshot ID (requires --from-id)", value_parser = clap::value_parser!(i64).range(1..))]
        to_id: Option<i64>,
        #[arg(
            long,
            help = "Existing history DB (read-only; growth does not create it)"
        )]
        db: Option<PathBuf>,
        #[arg(long, help = "Emit one JSON document; diagnostics go to stderr")]
        json: bool,
    },
    /// Rank read-only investigation suggestions; never performs cleanup.
    Suggest {
        #[arg(help = "Existing regular file or directory to investigate")]
        path: PathBuf,
        #[arg(long, default_value_t = 10, value_parser = parse_top, help = "Maximum candidate and deleted-open entries per list")]
        top: usize,
        #[arg(long, value_parser = parse_size, default_value = "100MB", help = "Minimum observed allocated bytes: B, KB/MB/GB/TB or KiB/MiB/GiB/TiB")]
        min_size: u64,
        #[arg(
            long,
            help = "Existing history DB (read-only; suggest does not create it)"
        )]
        db: Option<PathBuf>,
        #[arg(
            long,
            help = "Do not cross device-ID boundaries; history settings must match"
        )]
        one_file_system: bool,
        #[arg(long, help = "Emit one JSON document; diagnostics go to stderr")]
        json: bool,
    },
    /// Foreground inotify monitor (read-only); does not save history or run a daemon.
    Watch {
        #[arg(help = "Existing directory to monitor (not a symlink or regular file)")]
        path: PathBuf,
        #[arg(long, help = "Watch only the immediate directory, not its descendants")]
        no_recursive: bool,
        #[arg(long, value_parser = parse_size, default_value = "10MiB", help = "Positive allocated-byte growth per alert: B, KB/MB/GB/TB or KiB/MiB/GiB/TiB (default 10MiB)")]
        min_growth: u64,
        #[arg(
            long,
            help = "Limit growth alerts to recognized log filenames; other events/warnings remain"
        )]
        logs_only: bool,
        #[arg(long, default_value_t = 500, value_parser = clap::value_parser!(u64).range(0..=60_000), help = "Coalesce repeated inode writes over 0–60000 ms (default 500)")]
        debounce_ms: u64,
        #[arg(
            long,
            help = "Do not register child directories across st_dev boundaries (not mount-ID enforcement)"
        )]
        one_file_system: bool,
        #[arg(
            long,
            help = "Stream one JSON object per line; diagnostic text goes to stderr"
        )]
        jsonl: bool,
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=86_400), help = "Stop normally after 1–86400 seconds (otherwise run until SIGINT/SIGTERM)")]
        duration_secs: Option<u64>,
    },
}

fn parse_top(input: &str) -> Result<usize, String> {
    input
        .parse::<usize>()
        .ok()
        .filter(|&value| value > 0 && i64::try_from(value).is_ok())
        .ok_or_else(|| "value must be a positive integer no larger than i64::MAX".to_string())
}

fn parse_limit(input: &str) -> Result<usize, String> {
    parse_top(input).and_then(|value| {
        if value <= 10_000 {
            Ok(value)
        } else {
            Err("history limit must be between 1 and 10000".into())
        }
    })
}

fn parse_rate(input: &str) -> Result<u64, String> {
    let size = input.strip_suffix("/h").ok_or("rate must end in /h")?;
    parse_size(size)
}

fn parse_size(input: &str) -> Result<u64, String> {
    let split = input
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(input.len());
    let number = input[..split]
        .parse::<u64>()
        .map_err(|_| "expected a nonnegative integer size".to_string())?;
    let multiplier: u64 = match input[split..].to_ascii_uppercase().as_str() {
        "" | "B" => 1,
        "KB" => 1_000,
        "MB" => 1_000_000,
        "GB" => 1_000_000_000,
        "TB" => 1_000_000_000_000,
        "KIB" => 1 << 10,
        "MIB" => 1 << 20,
        "GIB" => 1 << 30,
        "TIB" => 1 << 40,
        _ => return Err("size unit must be B, KB, MB, GB, TB, KiB, MiB, GiB or TiB".into()),
    };
    number
        .checked_mul(multiplier)
        .ok_or("size exceeds u64".into())
}

#[cfg(test)]
mod tests {
    use super::parse_size;

    #[test]
    fn size_units_and_overflow() {
        assert_eq!(parse_size("100MB"), Ok(100_000_000));
        assert_eq!(parse_size("2MiB"), Ok(2_097_152));
        assert!(parse_size("-1").is_err());
        assert!(parse_size("1MBjunk").is_err());
        assert!(parse_size("18446744073709551615TB").is_err());
    }
}
