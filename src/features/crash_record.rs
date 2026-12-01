//! What the machine itself kept of a boot that ended badly.
//!
//! A journal stops when the host does, so a panic's own lines rarely reach
//! the disk. The kernel has a second place for them: pstore (EFI variables,
//! a RAM region that survives a reset, ACPI ERST), which it writes while it
//! dies and shows after the next boot under `/sys/fs/pstore`;
//! `systemd-pstore` moves the records to `/var/lib/systemd/pstore`. A record
//! there, written at the time the flight recorder stopped, is proof of a
//! kernel crash. A store with no record says the kernel did not see its own
//! end: power loss or a hard reset is then the likelier story.
//!
//! The other witness is a hardware watchdog that reports it reset the
//! machine (`/sys/class/watchdog/*/bootstatus`).
//!
//! Part of the last words (`postmortem.rs`): same opt-in, same root step,
//! same 8 KB. Read only; nothing here is removed or changed on the host.
//! The section markers below are what the platform reads
//! (`readLastWords` in `@connlog/agent-protocol`); both sides are held to
//! `packages/agent-protocol/fixtures/last-words.json`.

use std::fs;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

pub const SECTION: &str = "-- crash record --";
pub const STORE_PREFIX: &str = "store: ";
pub const NONE_SAVED: &str = "none saved";
pub const WATCHDOG_SECTION: &str = "-- watchdog --";
pub const WATCHDOG_RESET: &str = "reset the machine";

/// Where the kernel shows its records, and where systemd-pstore moves them.
const RECORD_DIRS: [&str; 2] = ["/sys/fs/pstore", "/var/lib/systemd/pstore"];
const BACKEND_FILE: &str = "/sys/module/pstore/parameters/backend";
const WATCHDOG_DIR: &str = "/sys/class/watchdog";

/// A record written this long before the recorder's last sample still
/// belongs to that boot's end: the recorder writes once a minute.
const SLACK_SECS: u64 = 120;
const MAX_FILES: usize = 16;
const MAX_FILE_BYTES: u64 = 256 * 1024;
const MAX_SUMMARY_BYTES: usize = 3 * 1024;
const LINES_AFTER_MARKER: usize = 24;
const TAIL_LINES: usize = 20;

/// `WDIOF_CARDRESET` (linux/watchdog.h): the watchdog caused the last reset.
const WDIOF_CARDRESET: u32 = 0x20;

/// Lines that say the kernel knew it was failing.
const MARKERS: [&str; 7] = [
    "Kernel panic",
    "Oops",
    "BUG:",
    "LOCKUP",
    "lockup",
    "general protection fault",
    "Hardware Error",
];

/// The backend pstore writes to, when one is registered.
pub fn parse_backend(raw: &str) -> Option<String> {
    let name = raw.trim();
    let known = !name.is_empty()
        && name != "(null)"
        && name.len() <= 32
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    known.then(|| name.to_string())
}

/// The part of a saved kernel log that explains the end: from two lines
/// before the first sign of trouble, else its last lines.
pub fn summarise(log: &str) -> String {
    let lines: Vec<&str> = log.lines().filter(|l| !l.trim().is_empty()).collect();
    let first = lines
        .iter()
        .position(|l| MARKERS.iter().any(|m| l.contains(m)));
    let mut kept: Vec<&str> = match first {
        Some(i) => {
            let from = i.saturating_sub(2);
            lines[from..lines.len().min(i + LINES_AFTER_MARKER)].to_vec()
        }
        None => lines[lines.len().saturating_sub(TAIL_LINES)..].to_vec(),
    };
    // The panic line names the reason; never lose it to the cut.
    if let Some(panic) = lines.iter().rev().find(|l| l.contains("Kernel panic")) {
        if !kept.contains(panic) {
            kept.push(panic);
        }
    }
    let mut out = String::new();
    for line in kept {
        if out.len() + line.len() + 1 > MAX_SUMMARY_BYTES {
            break;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// What a watchdog's `bootstatus` says, when it says the watchdog fired.
pub fn watchdog_line(name: &str, raw: &str) -> Option<String> {
    let raw = raw.trim();
    let status = match raw.strip_prefix("0x") {
        Some(hex) => u32::from_str_radix(hex, 16).ok()?,
        None => raw.parse::<u32>().ok()?,
    };
    (status & WDIOF_CARDRESET != 0)
        .then(|| format!("{name}: {WATCHDOG_RESET} (bootstatus 0x{status:x})"))
}

/// The sections to append to the last words: the crash record (or that the
/// store held none), and a watchdog that fired. Empty when the host has
/// neither a store nor a watchdog that fired.
pub fn sections(backend: Option<&str>, records: &[String], watchdogs: &[String]) -> String {
    let mut out = String::new();
    if backend.is_some() || !records.is_empty() {
        out.push_str(&format!(
            "\n{SECTION}\n{STORE_PREFIX}{}\n",
            backend.unwrap_or("unknown")
        ));
        if records.is_empty() {
            out.push_str(NONE_SAVED);
            out.push('\n');
        }
        for record in records {
            out.push_str(record);
            if !record.ends_with('\n') {
                out.push('\n');
            }
        }
    }
    if !watchdogs.is_empty() {
        out.push_str(&format!("\n{WATCHDOG_SECTION}\n"));
        for line in watchdogs {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// A plain file's text, bounded; nothing for a link or anything unreadable.
fn read_bounded(path: &Path) -> Option<String> {
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    (&mut file)
        .take(MAX_FILE_BYTES)
        .read_to_end(&mut bytes)
        .ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// Kernel log records under `dir` (itself and one level down) written at or
/// after `since` (unix seconds).
fn record_files(dir: &Path, since: u64, depth: u8, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if out.len() >= MAX_FILES {
            return;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_dir() && depth > 0 {
            record_files(&path, since, depth - 1, out);
        } else if meta.is_file()
            && entry.file_name().to_string_lossy().starts_with("dmesg")
            && u64::try_from(meta.mtime()).unwrap_or(0) >= since
        {
            out.push(path);
        }
    }
}

/// The summaries of the records in `dirs` from the boot that stopped at
/// `stopped_at`. systemd-pstore leaves both the parts and `dmesg.txt`, the
/// parts joined: where there is one, it is the record.
pub fn collect_records(dirs: &[&Path], stopped_at: u64) -> Vec<String> {
    let since = stopped_at.saturating_sub(SLACK_SECS);
    let mut files = Vec::new();
    for dir in dirs {
        record_files(dir, since, 2, &mut files);
    }
    let joined: Vec<PathBuf> = files
        .iter()
        .filter(|p| p.file_name().is_some_and(|n| n == "dmesg.txt"))
        .cloned()
        .collect();
    let mut chosen = if joined.is_empty() { files } else { joined };
    // A record's parts are numbered from its end: the highest name is the
    // earliest text.
    chosen.sort();
    chosen.reverse();
    let log: String = chosen
        .iter()
        .filter_map(|p| read_bounded(p))
        .collect::<Vec<_>>()
        .join("\n");
    let summary = summarise(&log);
    if summary.trim().is_empty() {
        Vec::new()
    } else {
        vec![summary]
    }
}

fn watchdogs_that_fired(dir: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut lines: Vec<String> = entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.starts_with("watchdog")
                || !name.bytes().all(|b| b.is_ascii_alphanumeric())
                || name.len() > 16
            {
                return None;
            }
            let raw = fs::read_to_string(entry.path().join("bootstatus")).ok()?;
            watchdog_line(&name, &raw)
        })
        .collect();
    lines.sort();
    lines.truncate(4);
    lines
}

/// What this host kept of the boot whose recorder stopped at `stopped_at`.
pub fn gather(stopped_at: u64) -> String {
    let backend = fs::read_to_string(BACKEND_FILE)
        .ok()
        .and_then(|raw| parse_backend(&raw));
    let dirs: Vec<&Path> = RECORD_DIRS.iter().map(Path::new).collect();
    let records = collect_records(&dirs, stopped_at);
    let watchdogs = watchdogs_that_fired(Path::new(WATCHDOG_DIR));
    sections(backend.as_deref(), &records, &watchdogs)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PANIC: &str = "Panic#1 Part1\n\
<6>[  812.101] sysrq: Trigger a crash\n\
<0>[  812.102] Kernel panic - not syncing: sysrq triggered crash\n\
<4>[  812.103] CPU: 2 PID: 911 Comm: bash Not tainted 6.8.0\n\
<4>[  812.104] Call Trace:\n";

    #[test]
    fn a_backend_is_a_plain_name_or_nothing() {
        assert_eq!(parse_backend("efi_pstore\n"), Some("efi_pstore".into()));
        assert_eq!(parse_backend("ramoops"), Some("ramoops".into()));
        assert_eq!(parse_backend("(null)\n"), None);
        assert_eq!(parse_backend(""), None);
        assert_eq!(parse_backend("a b"), None);
    }

    #[test]
    fn the_summary_starts_just_before_the_first_sign_of_trouble() {
        let mut log: String = (0..100).map(|i| format!("quiet line {i}\n")).collect();
        log.push_str(PANIC);
        let out = summarise(&log);
        assert!(
            out.starts_with("Panic#1 Part1\n<6>[  812.101] sysrq"),
            "{out}"
        );
        assert!(out.contains("Kernel panic - not syncing: sysrq triggered crash"));
        assert!(!out.contains("quiet line"));
    }

    #[test]
    fn the_panic_line_survives_a_long_trace() {
        let mut log = String::from("BUG: unable to handle page fault\n");
        for i in 0..60 {
            log.push_str(&format!(" trace {i}\n"));
        }
        log.push_str("Kernel panic - not syncing: Fatal exception\n");
        let out = summarise(&log);
        assert!(out.starts_with("BUG: unable to handle page fault\n"));
        assert!(out.ends_with("Kernel panic - not syncing: Fatal exception\n"));
        assert!(!out.contains("trace 40"));
    }

    #[test]
    fn a_log_without_a_marker_keeps_its_end_and_stays_bounded() {
        let log: String = (0..100).map(|i| format!("line {i}\n")).collect();
        let out = summarise(&log);
        assert!(out.starts_with("line 80\n") && out.ends_with("line 99\n"));
        let wide: String = (0..40).map(|_| format!("{}\n", "x".repeat(500))).collect();
        assert!(summarise(&wide).len() <= MAX_SUMMARY_BYTES);
        assert_eq!(summarise(""), "");
    }

    #[test]
    fn only_a_watchdog_that_fired_is_reported() {
        assert_eq!(
            watchdog_line("watchdog0", "32\n").as_deref(),
            Some("watchdog0: reset the machine (bootstatus 0x20)")
        );
        assert!(watchdog_line("watchdog0", "0x21").is_some());
        assert_eq!(watchdog_line("watchdog0", "0\n"), None);
        assert_eq!(watchdog_line("watchdog0", "1"), None);
        assert_eq!(watchdog_line("watchdog0", "junk"), None);
    }

    #[test]
    fn sections_say_what_the_store_held() {
        assert_eq!(sections(None, &[], &[]), "");
        assert_eq!(
            sections(Some("efi_pstore"), &[], &[]),
            "\n-- crash record --\nstore: efi_pstore\nnone saved\n"
        );
        let with = sections(
            Some("ramoops"),
            &[PANIC.to_string()],
            &["watchdog0: reset the machine (bootstatus 0x20)".to_string()],
        );
        assert!(with.contains("store: ramoops\nPanic#1 Part1\n"), "{with}");
        assert!(!with.contains(NONE_SAVED));
        assert!(
            with.ends_with("\n-- watchdog --\nwatchdog0: reset the machine (bootstatus 0x20)\n")
        );
        // Records systemd already moved, on a host whose store is not named.
        assert!(sections(None, &[PANIC.to_string()], &[]).contains("store: unknown\n"));
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("connlog-cr-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn reads_the_records_of_that_boot_and_no_older_ones() {
        let dir = temp_dir("records");
        fs::write(dir.join("dmesg-efi_pstore-170000000001001"), PANIC).unwrap();
        fs::write(dir.join("console-ramoops-0"), "Kernel panic elsewhere\n").unwrap();
        std::os::unix::fs::symlink("/etc/shadow", dir.join("dmesg-link")).unwrap();

        // Written just now: after a boot that stopped in the past.
        let found = collect_records(&[&dir], 1_000);
        assert_eq!(found.len(), 1);
        assert!(found[0].contains("sysrq triggered crash"), "{}", found[0]);
        assert!(!found[0].contains("elsewhere"));

        // A boot that stops in the future has no record here yet.
        assert!(collect_records(&[&dir], u64::MAX / 2).is_empty());
        assert!(collect_records(&[&dir.join("missing")], 0).is_empty());
    }

    #[test]
    fn where_systemd_joined_the_parts_the_joined_file_is_the_record() {
        let dir = temp_dir("joined");
        let sub = dir.join("1700000000");
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("dmesg-efi_pstore-170000000001001"), "part one\n").unwrap();
        fs::write(sub.join("dmesg.txt"), PANIC).unwrap();
        let found = collect_records(&[&dir], 0);
        assert_eq!(found.len(), 1);
        assert!(!found[0].contains("part one"));
        assert!(found[0].contains("Kernel panic"));
    }

    #[test]
    fn parts_are_joined_from_the_earliest_text() {
        let dir = temp_dir("parts");
        fs::write(dir.join("dmesg-efi_pstore-170000000002001"), "early\n").unwrap();
        fs::write(dir.join("dmesg-efi_pstore-170000000001001"), "late\n").unwrap();
        assert_eq!(collect_records(&[&dir], 0), ["early\nlate\n"]);
    }

    const LAST_WORDS: &str = protocol_fixture!("last-words.json");

    /// The agent's half of `last-words.json`: the platform reads these
    /// markers, so they are in its fixtures as the agent writes them.
    #[test]
    fn the_shared_fixtures_carry_the_markers_as_written_here() {
        let fixtures: Vec<serde_json::Value> = serde_json::from_str(LAST_WORDS).unwrap();
        let texts: Vec<&str> = fixtures
            .iter()
            .map(|f| f["text"].as_str().unwrap())
            .collect();
        let none = sections(Some("efi_pstore"), &[], &[]);
        assert!(texts.iter().any(|t| t.contains(none.trim_start())));
        let fired = sections(None, &[], &[watchdog_line("watchdog0", "32").unwrap()]);
        assert!(texts.iter().any(|t| t.contains(fired.trim_start())));
        assert!(texts
            .iter()
            .any(|t| t.contains(&format!("{SECTION}\n{STORE_PREFIX}")) && t.contains("Panic#1")));
    }
}
