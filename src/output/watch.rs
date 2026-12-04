use disk_space_detective::watcher::Record;
use std::io::{self, Write};

pub fn print(out: &mut impl Write, event: &Record) -> io::Result<()> {
    let clock = event
        .timestamp
        .split('T')
        .nth(1)
        .unwrap_or(&event.timestamp);
    writeln!(
        out,
        "[{clock}] {}{}",
        event.kind.to_ascii_uppercase(),
        if event.coverage_complete {
            ""
        } else {
            " [PARTIAL]"
        }
    )?;
    if let Some(old) = &event.old_path {
        writeln!(out, "  {}", old.to_string_lossy().escape_debug())?;
        writeln!(
            out,
            "  → {}",
            event
                .path
                .as_ref()
                .map(|p| p.to_string_lossy().escape_debug().to_string())
                .unwrap_or_default()
        )?;
    } else if let Some(path) = &event.path {
        writeln!(out, "  {}", path.to_string_lossy().escape_debug())?;
    }
    if let Some(delta) = event.allocated_growth_bytes {
        let sign = if delta >= 0 { "+" } else { "-" };
        let amount = u64::try_from(delta.unsigned_abs()).unwrap_or(u64::MAX);
        writeln!(
            out,
            "  Allocated change: {sign}{} ({sign}{amount} bytes)",
            super::text::human(amount)
        )?;
    }
    if let (Some(ms), Some(rate)) = (event.elapsed_ms, event.average_rate_bytes_per_hour) {
        writeln!(
            out,
            "  Session observation: {ms} ms; average: {rate:.1} allocated bytes/hour"
        )?;
    }
    if let Some(message) = &event.message {
        writeln!(out, "  {}", message.escape_debug())?;
    }
    out.flush()
}

#[cfg(test)]
mod tests {
    use super::print;
    use disk_space_detective::watcher::{Monitor, WatchOptions};
    use std::path::PathBuf;

    #[test]
    fn text_escapes_untrusted_filenames_and_messages() {
        let dir = tempfile::tempdir().unwrap();
        let mut monitor = Monitor::start(dir.path(), WatchOptions::default()).unwrap();
        let mut record = monitor.take_startup().remove(0);
        record.path = Some(PathBuf::from("/tmp/\x1b[2J\nname"));
        record.message = Some("warning:\x1b[31m".into());
        let mut out = Vec::new();
        print(&mut out, &record).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains('\x1b'));
        assert!(text.contains("\\u{1b}[2J\\nname"));
    }
}
