use disk_space_detective::{
    ScanReport, advisor::AdvisorReport, growth::GrowthReport, history::Snapshot,
    procfs::DeletedReport, scanner::EntrySize,
};

use std::io::{self, Write};

macro_rules! emit {
    ($out:expr, $($arg:tt)*) => { writeln!($out, $($arg)*)? };
}

pub(super) fn human(bytes: u64) -> String {
    let mut amount = bytes as f64;
    let mut unit = "B";
    for next in ["KiB", "MiB", "GiB", "TiB", "PiB", "EiB"] {
        if amount < 1024.0 {
            break;
        }
        amount /= 1024.0;
        unit = next;
    }
    format!("{amount:.1} {unit}")
}

fn listing(out: &mut impl Write, entries: &[EntrySize], apparent: bool) -> io::Result<()> {
    for (index, entry) in entries.iter().enumerate() {
        emit!(
            out,
            "{}. {}   {}",
            index + 1,
            entry.path.display(),
            human(entry.selected_bytes(apparent))
        );
    }
    Ok(())
}

pub fn print(out: &mut impl Write, report: &ScanReport, apparent: bool) -> io::Result<()> {
    emit!(
        out,
        "Disk Space Detective\nScan: {}\n",
        report.root.display()
    );
    emit!(out, "Total allocated: {}", human(report.allocated_bytes));
    emit!(out, "Total apparent:  {}", human(report.apparent_bytes));
    emit!(out, "Files:           {}", report.file_count);
    emit!(out, "Directories:     {}", report.directory_count);
    emit!(out, "Errors:          {}", report.errors.len());
    emit!(out, "\nLargest files:");
    listing(out, &report.files, apparent)?;
    emit!(out, "\nLargest directories:");
    listing(out, &report.directories, apparent)?;
    Ok(())
}

pub fn print_deleted(out: &mut impl Write, report: &DeletedReport) -> io::Result<()> {
    emit!(out, "Disk Space Detective\nDeleted Files Still Open\n");
    emit!(out, "Unique deleted files: {}", report.unique_file_count);
    emit!(
        out,
        "Open FD references:  {}",
        report.descriptor_reference_count
    );
    emit!(
        out,
        "Estimated allocated: {}",
        human(report.total_allocated_bytes)
    );
    emit!(
        out,
        "Total apparent:      {}",
        human(report.total_apparent_bytes)
    );
    emit!(out, "Processes involved:  {}", report.process_count);
    emit!(out, "\nLargest deleted files:");
    for (index, file) in report.files.iter().enumerate() {
        let path = file
            .references
            .iter()
            .find_map(|reference| reference.last_known_path.as_ref());
        emit!(
            out,
            "\n{}. {}",
            index + 1,
            path.map_or_else(|| "<unknown>".into(), |path| path.display().to_string())
        );
        emit!(
            out,
            "   Allocated: {} (block estimate)",
            human(file.allocated_bytes)
        );
        emit!(out, "   Apparent:  {}", human(file.apparent_bytes));
        emit!(out, "   Device:    {}", file.device_id);
        emit!(out, "   Inode:     {}", file.inode);
        for reference in &file.references {
            emit!(
                out,
                "   Owner:     {} (PID {}, FD {})",
                reference.process_name,
                reference.pid,
                reference.fd
            );
        }
    }
    if report.skipped_process_count > 0 || report.skipped_descriptor_count > 0 {
        emit!(
            out,
            "\nWarning: {} processes and {} descriptors could not be inspected. Results may be incomplete.",
            report.skipped_process_count,
            report.skipped_descriptor_count
        );
    }
    if report.raced_process_count > 0 || report.raced_descriptor_count > 0 {
        emit!(
            out,
            "\nRaces: {} processes and {} descriptors disappeared during inspection.",
            report.raced_process_count,
            report.raced_descriptor_count
        );
    }
    Ok(())
}

fn signed(bytes: i128) -> String {
    if bytes < 0 {
        format!("-{}", human(bytes.unsigned_abs() as u64))
    } else {
        format!("+{}", human(bytes as u64))
    }
}

fn human_rate(rate: f64) -> String {
    let mut amount = rate.abs();
    let mut unit = "B";
    for next in ["KiB", "MiB", "GiB", "TiB", "PiB", "EiB"] {
        if amount < 1024.0 {
            break;
        }
        amount /= 1024.0;
        unit = next;
    }
    format!(
        "{}{amount:.1} {unit}/hour",
        if rate < 0.0 { "-" } else { "+" }
    )
}

pub fn print_snapshot(
    out: &mut impl Write,
    snapshot: &Snapshot,
    db: &std::path::Path,
) -> io::Result<()> {
    emit!(
        out,
        "DiskSentry — Snapshot Created\n\nPath: {}\nSnapshot ID: {}\nTimestamp: {}",
        snapshot.root.display(),
        snapshot.id,
        snapshot.timestamp_utc
    );
    emit!(
        out,
        "Allocated: {}\nApparent: {}\nFiles: {}\nDirectories: {}\nScan errors: {}\nComplete: {}\nDatabase: {}",
        human(snapshot.total_allocated_bytes as u64),
        human(snapshot.total_apparent_bytes as u64),
        snapshot.file_count,
        snapshot.directory_count,
        snapshot.error_count,
        snapshot.complete,
        db.display()
    );
    for error in &snapshot.errors {
        eprintln!("scan warning: {error}");
    }
    Ok(())
}

pub fn print_history(
    out: &mut impl Write,
    root: &std::path::Path,
    snapshots: &[Snapshot],
) -> io::Result<()> {
    emit!(
        out,
        "DiskSentry — Disk Usage History\nPath: {}",
        root.display()
    );
    if snapshots.is_empty() {
        emit!(
            out,
            "No snapshots yet. Run `detective snapshot {}`.",
            root.display()
        );
        return Ok(());
    }
    emit!(
        out,
        "ID  Timestamp UTC               Allocated  Observed change  Files  Directories  Complete"
    );
    for s in snapshots {
        emit!(
            out,
            "{}  {}  {}  {}  {}  {}  {}",
            s.id,
            s.timestamp_utc,
            human(s.total_allocated_bytes as u64),
            s.allocated_change_bytes.map_or_else(|| "—".into(), signed),
            s.file_count,
            s.directory_count,
            s.complete
        );
    }
    if snapshots.iter().any(|snapshot| !snapshot.complete) {
        emit!(
            out,
            "Warning: incomplete scans may make observed changes unreliable."
        );
    }
    Ok(())
}

pub fn print_growth(
    out: &mut impl Write,
    report: &GrowthReport,
    logs_only: bool,
) -> io::Result<()> {
    emit!(
        out,
        "DiskSentry — Growth Analysis\nPath: {}\nFrom snapshot: {} ({})\nTo snapshot: {} ({})\nElapsed: {} ms ({:.6} hours)",
        report.root.display(),
        report.from_id,
        report.from_timestamp_utc,
        report.to_id,
        report.to_timestamp_utc,
        report.elapsed_ms,
        report.elapsed_ms as f64 / 3_600_000.0
    );
    emit!(
        out,
        "Previous allocated: {}\nCurrent allocated: {}\nObserved net change: {}\nAverage rate: {}",
        human(report.previous_allocated_bytes as u64),
        human(report.current_allocated_bytes as u64),
        signed(report.total_allocated_change_bytes),
        human_rate(report.average_rate_bytes_per_hour)
    );
    for warning in &report.warnings {
        emit!(out, "Warning: {warning}");
    }
    if !logs_only {
        emit!(out, "\nDirectory changes:");
        for (i, d) in report.directories.iter().enumerate() {
            emit!(
                out,
                "{}. {} {} ({:?})",
                i + 1,
                d.path.display(),
                d.allocated_growth_bytes
                    .map_or_else(|| "uncertain".into(), signed),
                d.kind
            );
        }
        emit!(out, "\nFile changes:");
        for (i, f) in report.files.iter().enumerate() {
            emit!(
                out,
                "{}. {} {} ({:?}){}",
                i + 1,
                f.path.display(),
                f.allocated_growth_bytes
                    .map_or_else(|| "uncertain".into(), signed),
                f.kind,
                f.previous_path
                    .as_ref()
                    .map_or_else(String::new, |p| format!(" from {}", p.display()))
            );
        }
    }
    emit!(out, "\nRapidly Growing Logs (matched files only):");
    for (i, f) in report.rapid_logs.iter().enumerate() {
        emit!(
            out,
            "{}. {}\n   Previous: {}\n   Current: {}\n   Growth: {}\n   Average rate: {}",
            i + 1,
            f.path.display(),
            human(f.previous_allocated_bytes.unwrap_or(0) as u64),
            human(f.current_allocated_bytes.unwrap_or(0) as u64),
            signed(f.allocated_growth_bytes.unwrap_or(0)),
            human_rate(f.growth_rate_bytes_per_hour.unwrap_or(0.0))
        );
    }
    Ok(())
}

pub fn print_suggestions(out: &mut impl Write, report: &AdvisorReport) -> io::Result<()> {
    emit!(
        out,
        "DiskSentry — Cleanup Advisor\nScanned: {}\nObserved allocated: {}\nCandidates identified: {}\nScan complete: {}",
        report.root.display(),
        human(report.allocated_bytes),
        report.candidate_count,
        report.scan_complete
    );
    if let (Some(from), Some(to)) = (report.history_from_id, report.history_to_id) {
        emit!(out, "Historical comparison: snapshots {from} → {to}");
    }
    emit!(
        out,
        "\nTop Candidates (investigation priority, not deletion advice):"
    );
    for (index, candidate) in report.candidates.iter().enumerate() {
        emit!(
            out,
            "\n{}. {}\n   Observed allocated: {}\n   Category: {:?} | Risk: {:?} | Confidence: {:?} | Score: {}/100",
            index + 1,
            candidate.path.display(),
            human(candidate.allocated_bytes),
            candidate.category,
            candidate.risk,
            candidate.confidence,
            candidate.score
        );
        for factor in &candidate.score_factors {
            emit!(out, "   Score factor: {factor}");
        }
        for reason in &candidate.reasons {
            emit!(out, "   Reason: {reason}");
        }
        if let Some(evidence) = &candidate.growth
            && evidence.current_matches_snapshot
            && evidence.snapshots_complete
            && let (Some(delta), Some(rate)) = (
                evidence.allocated_growth_bytes,
                evidence.growth_rate_bytes_per_hour,
            )
        {
            emit!(
                out,
                "   Observed historical change: {delta:+} bytes over {} ms, average {rate:+.1} bytes/hour",
                evidence.elapsed_ms
            );
        }
        for action in &candidate.manual_actions {
            emit!(out, "   Manual next step: {action}");
        }
        for warning in &candidate.warnings {
            emit!(out, "   Caution: {warning}");
        }
        if let Some(dir) = &candidate.overlaps_with {
            emit!(
                out,
                "   Included within directory: {} (sizes overlap)",
                dir.display()
            );
        }
    }
    emit!(
        out,
        "\nDeleted-but-open findings (system-wide, not included in scanned totals): {}",
        report.deleted_open_count
    );
    for finding in &report.deleted_open {
        emit!(
            out,
            "   Device {} inode {} — estimated allocated {}",
            finding.device_id,
            finding.inode,
            human(finding.allocated_bytes)
        );
        for reference in &finding.references {
            emit!(
                out,
                "   Owner: {} PID {} FD {} ({})",
                reference.process_name,
                reference.pid,
                reference.fd,
                reference
                    .last_known_path
                    .as_ref()
                    .map_or_else(|| "unknown path".into(), |p| p.display().to_string())
            );
        }
        for action in &finding.manual_actions {
            emit!(out, "   Manual next step: {action}");
        }
    }
    emit!(out, "\nWarnings:");
    for warning in &report.warnings {
        emit!(out, "- {warning}");
    }
    emit!(
        out,
        "- Read-only analysis. No files, services, processes or history records were modified."
    );
    Ok(())
}
