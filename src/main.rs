mod cli;
mod output;

use clap::Parser;
use cli::{Cli, Command};
use disk_space_detective::{ScanOptions, advisor, growth, history, procfs, scan, watcher};
use std::io::Write;
use std::process::ExitCode;
use std::sync::{Arc, atomic::AtomicBool};

fn main() -> ExitCode {
    let Cli { command } = Cli::parse();
    match command {
        Command::Scan {
            path,
            top,
            min_size,
            apparent_size,
            one_file_system,
            json,
        } => run_scan(path, top, min_size, apparent_size, one_file_system, json),
        Command::OpenDeleted {
            top,
            min_size,
            pid,
            json,
        } => run_open_deleted(top, min_size, pid, json),
        Command::Snapshot {
            path,
            db,
            one_file_system,
            json,
        } => phase3(|| run_snapshot(&path, db.as_deref(), one_file_system, json)),
        Command::History {
            path,
            limit,
            db,
            json,
        } => phase3(|| run_history(&path, limit, db.as_deref(), json)),
        Command::Growth {
            path,
            top,
            min_growth,
            logs_only,
            min_rate,
            from_id,
            to_id,
            db,
            json,
        } => phase3(|| {
            run_growth(
                &path,
                db.as_deref(),
                top,
                min_growth,
                logs_only,
                min_rate,
                from_id,
                to_id,
                json,
            )
        }),
        Command::Suggest {
            path,
            top,
            min_size,
            db,
            one_file_system,
            json,
        } => phase3(|| {
            let options = advisor::SuggestOptions {
                top,
                min_size,
                db,
                one_file_system,
            };
            let report = advisor::suggest(&path, &options)?;
            for warning in &report.warnings {
                eprintln!("warning: {warning}");
            }
            for error in &report.scan_errors {
                eprintln!("scan warning: {error}");
            }
            if json {
                output::json::print_value(&report)?;
            } else {
                text_output(|out| output::text::print_suggestions(out, &report))?;
            }
            Ok(())
        }),
        Command::Watch {
            path,
            no_recursive,
            min_growth,
            logs_only,
            debounce_ms,
            one_file_system,
            jsonl,
            duration_secs,
        } => run_watch(
            &path,
            watcher::WatchOptions {
                recursive: !no_recursive,
                one_file_system,
                min_growth,
                logs_only,
                debounce_ms,
                duration_secs,
            },
            jsonl,
        ),
    }
}

fn run_watch(path: &std::path::Path, options: watcher::WatchOptions, jsonl: bool) -> ExitCode {
    let mut monitor = match watcher::Monitor::start(path, options) {
        Ok(monitor) => monitor,
        Err(err) => {
            eprintln!("watch: {}", err.to_string().escape_debug());
            return ExitCode::FAILURE;
        }
    };
    let stop = Arc::new(AtomicBool::new(false));
    for signal in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
        if let Err(err) = signal_hook::flag::register(signal, Arc::clone(&stop)) {
            eprintln!("watch: cannot register signal handler: {err}");
            return ExitCode::FAILURE;
        }
    }
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let result = monitor.run(
        |record| {
            if matches!(
                record.kind.as_str(),
                "coverage_warning" | "queue_overflow" | "recovery_failed" | "coverage_lost"
            ) {
                eprintln!(
                    "watch: {}",
                    record
                        .message
                        .as_deref()
                        .unwrap_or(&record.kind)
                        .escape_debug()
                );
            }
            if jsonl {
                serde_json::to_writer(&mut out, record)?;
                out.write_all(b"\n")?;
                out.flush()
            } else {
                output::watch::print(&mut out, record)
            }
        },
        stop,
    );
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("watch: {}", err.to_string().escape_debug());
            ExitCode::FAILURE
        }
    }
}

fn run_scan(
    path: std::path::PathBuf,
    top: usize,
    min_size: u64,
    apparent_size: bool,
    one_file_system: bool,
    json: bool,
) -> ExitCode {
    if json {
        eprintln!("Scanning {}", path.display());
    }
    let mut report = match scan(&path, ScanOptions { one_file_system }) {
        Ok(report) => report,
        Err(err) => {
            eprintln!("{}: {err}", path.display());
            return ExitCode::FAILURE;
        }
    };
    for error in &report.errors {
        eprintln!("warning: {error}");
    }
    output::ranking(&mut report.files, apparent_size, min_size, top);
    output::ranking(&mut report.directories, apparent_size, min_size, top);
    if json && let Err(err) = output::json::print(&report) {
        return output_error(err);
    }
    if !json {
        let stdout = std::io::stdout();
        if let Err(err) = output::text::print(&mut stdout.lock(), &report, apparent_size) {
            return output_error(err);
        }
    }
    ExitCode::SUCCESS
}

fn run_open_deleted(top: usize, min_size: u64, pid: Option<u32>, json: bool) -> ExitCode {
    if json {
        eprintln!("Inspecting /proc descriptors");
    }
    let mut report = match procfs::inspect(pid) {
        Ok(report) => report,
        Err(err) => {
            eprintln!("open-deleted: {err}");
            return ExitCode::FAILURE;
        }
    };
    for error in &report.errors {
        eprintln!("warning: {error}");
    }
    if report.skipped_process_count > 0 || report.skipped_descriptor_count > 0 {
        eprintln!("warning: results may be incomplete (inaccessible processes or descriptors)");
    }
    report.files.retain(|file| file.allocated_bytes >= min_size);
    report.files.truncate(top);
    if json {
        if let Err(err) = output::json::print_deleted(&report) {
            return output_error(err);
        }
    } else {
        let stdout = std::io::stdout();
        if let Err(err) = output::text::print_deleted(&mut stdout.lock(), &report) {
            return output_error(err);
        }
    }
    ExitCode::SUCCESS
}

fn phase3(action: impl FnOnce() -> history::Result<()>) -> ExitCode {
    match action() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err)
            if err
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::BrokenPipe) =>
        {
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn output_error(err: std::io::Error) -> ExitCode {
    if err.kind() == std::io::ErrorKind::BrokenPipe {
        ExitCode::SUCCESS
    } else {
        eprintln!("output: {err}");
        ExitCode::FAILURE
    }
}

fn text_output(
    action: impl FnOnce(&mut std::io::StdoutLock<'_>) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let stdout = std::io::stdout();
    action(&mut stdout.lock())
}

fn database(db: Option<&std::path::Path>) -> history::Result<history::HistoryDb> {
    let location = match db {
        Some(path) => path.to_path_buf(),
        None => history::default_db_path()?,
    };
    history::HistoryDb::open(&location)
}

fn run_snapshot(
    path: &std::path::Path,
    db: Option<&std::path::Path>,
    one_file_system: bool,
    json: bool,
) -> history::Result<()> {
    // Reject invalid roots before creating a history database or its parent.
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.is_file() && !metadata.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "snapshot root must be a regular file or directory, not a symlink",
        )
        .into());
    }
    history::normalize_root(path)?;
    let mut database = database(db)?;
    if json {
        eprintln!("Recording snapshot for {}", path.display());
    }
    let snapshot = database.snapshot(path, one_file_system)?;
    if json {
        for error in &snapshot.errors {
            eprintln!("scan warning: {error}");
        }
        output::json::print_value(
            &serde_json::json!({"snapshot": snapshot, "database": database.path.to_string_lossy()}),
        )?;
    } else {
        text_output(|out| output::text::print_snapshot(out, &snapshot, &database.path))?;
    }
    Ok(())
}

fn run_history(
    path: &std::path::Path,
    limit: usize,
    db: Option<&std::path::Path>,
    json: bool,
) -> history::Result<()> {
    let root = history::normalize_root(path)?;
    let location = db
        .map(std::path::Path::to_path_buf)
        .map_or_else(history::default_db_path, Ok)?;
    // History queries are diagnostic: do not create a DB merely to say it is empty.
    let snapshots = if location.exists() {
        history::HistoryDb::open_readonly(&location)?.history(&root, limit)?
    } else {
        Vec::new()
    };
    if json {
        output::json::print_value(
            &serde_json::json!({"root": root.to_string_lossy(), "snapshots": snapshots}),
        )?;
    } else {
        text_output(|out| output::text::print_history(out, &root, &snapshots))?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_growth(
    path: &std::path::Path,
    db: Option<&std::path::Path>,
    top: usize,
    min_growth: u64,
    logs_only: bool,
    min_rate: u64,
    from_id: Option<i64>,
    to_id: Option<i64>,
    json: bool,
) -> history::Result<()> {
    let location = db
        .map(std::path::Path::to_path_buf)
        .map_or_else(history::default_db_path, Ok)?;
    if !location.exists() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!(
                "history database {} does not exist; run `detective snapshot {}` twice",
                location.display(),
                path.display()
            ),
        )
        .into());
    }
    let database = history::HistoryDb::open_readonly(&location)?;
    let (previous, current) = database.select_pair(path, from_id, to_id)?;
    let mut report = growth::compare(&previous, &current)?;
    report.select(top, min_growth, logs_only, min_rate as f64);
    for warning in &report.warnings {
        eprintln!("warning: {warning}");
    }
    if json {
        output::json::print_value(&report)?;
    } else {
        text_output(|out| output::text::print_growth(out, &report, logs_only))?;
    }
    Ok(())
}
