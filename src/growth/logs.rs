use std::path::Path;

/// A filename heuristic, never an assertion about file contents. Rotations
/// include numeric .log.N and common compressed suffixes; location alone is
/// not enough to classify arbitrary files in /var/log.
pub fn is_log_candidate(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let name = name.to_ascii_lowercase();
    if [
        "syslog",
        "messages",
        "kern.log",
        "auth.log",
        "daemon.log",
        "secure",
    ]
    .contains(&name.as_str())
        || name.ends_with(".log")
    {
        return true;
    }
    if let Some((_, suffix)) = name.rsplit_once(".log.") {
        let number = suffix.split('.').next().unwrap_or("");
        let ending = &suffix[number.len()..];
        if !number.is_empty()
            && number.bytes().all(|b| b.is_ascii_digit())
            && ["", ".gz", ".xz", ".zst"].contains(&ending)
        {
            return true;
        }
    }
    let under_log = path
        .components()
        .any(|component| component.as_os_str() == "log");
    under_log && ["auth", "daemon", "mail", "user"].contains(&name.as_str())
}

#[cfg(test)]
mod tests {
    use super::is_log_candidate;
    use std::path::Path;

    #[test]
    fn log_names_and_rotations() {
        for name in [
            "app.log",
            "app.log.1",
            "app.log.12.gz",
            "syslog",
            "messages",
            "kern.log",
            "/var/log/auth",
        ] {
            assert!(is_log_candidate(Path::new(name)), "{name}");
        }
        for name in [
            "image.png",
            "catalog.txt",
            "/var/log/picture.jpg",
            "app.log.bad",
            "app.log.1.zip",
        ] {
            assert!(!is_log_candidate(Path::new(name)), "{name}");
        }
    }
}
