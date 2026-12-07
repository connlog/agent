//! The agent's report of its own panics (roadmap Q.5).
//!
//! A panic hook, installed when the daemon starts, keeps the newest panic in
//! the state directory (`last-panic.json`) and counts the ones before it;
//! the daemon posts it to `/api/agents/panic` once the platform answers
//! again, and the platform hands it to error tracking, tagged with this
//! version. Collectors catch their own panics (`catch_unwind`), so most
//! never stop the agent and would otherwise be seen by nobody.
//!
//! Only what is compiled into the binary leaves the host: where in the
//! source it panicked, the thread's name, and the message only when it is
//! fixed text in the code (a `&'static str` payload). A message formatted at
//! run time could hold a value from this host (a path, an address), so it is
//! withheld and sent as `null`. The format is held to
//! `packages/agent-protocol/fixtures/panic-reports.json`.
//!
//! The hook must never panic itself (a panic inside the hook aborts the
//! process), so everything in it is a `Result` that is dropped, and the
//! previous hook (the default prints the panic to the journal) always runs.

use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub const PANIC_FILE: &str = "last-panic.json";
pub const FORMAT_VERSION: u32 = 1;
/// The platform's bounds (`panics.ts`), in UTF-16 units as it counts them.
pub const LOCATION_MAX: usize = 200;
pub const MESSAGE_MAX: usize = 500;
pub const THREAD_MAX: usize = 64;

/// One writer at a time: two threads can panic at once, and the sender
/// clears under the same lock.
static FILE_LOCK: Mutex<()> = Mutex::new(());
/// A report waits on disk: set at start when one is there, and by the hook.
static PENDING: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PanicReport {
    pub version: u32,
    pub agent_version: String,
    pub location: String,
    pub message: Option<String>,
    pub thread: Option<String>,
    pub panicked_at: u64,
    pub count: u64,
}

/// What one panic says, before it is cut to the bounds.
pub struct PanicParts<'a> {
    pub agent_version: &'a str,
    pub location: String,
    pub message: Option<&'a str>,
    pub thread: Option<&'a str>,
    pub panicked_at: u64,
}

/// Printable only: a control character becomes `?`.
fn printable(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// The first `max` UTF-16 units of `text`, never splitting a character.
fn cut_front(text: &str, max: usize) -> String {
    let mut units = 0;
    text.chars()
        .take_while(|c| {
            units += c.len_utf16();
            units <= max
        })
        .collect()
}

/// The last `max` UTF-16 units: a location keeps its line and column.
fn cut_back(text: &str, max: usize) -> String {
    let mut units = 0;
    let mut kept: Vec<char> = text
        .chars()
        .rev()
        .take_while(|c| {
            units += c.len_utf16();
            units <= max
        })
        .collect();
    kept.reverse();
    kept.into_iter().collect()
}

/// Empty text says nothing: sent as `null`.
fn optional(text: Option<&str>, max: usize) -> Option<String> {
    text.map(|t| cut_front(&printable(t), max))
        .filter(|t| !t.is_empty())
}

/// The report of a panic, counting the `previous` one still waiting.
pub fn report_of(parts: PanicParts<'_>, previous: Option<&PanicReport>) -> PanicReport {
    let location: String = printable(&parts.location)
        .chars()
        .map(|c| if c.is_whitespace() { '_' } else { c })
        .collect();
    PanicReport {
        version: FORMAT_VERSION,
        agent_version: parts.agent_version.to_string(),
        location: cut_back(&location, LOCATION_MAX),
        message: optional(parts.message, MESSAGE_MAX),
        thread: optional(parts.thread, THREAD_MAX),
        panicked_at: parts.panicked_at.max(1),
        count: previous.map_or(1, |p| p.count.saturating_add(1)),
    }
}

fn path_in(state_dir: &Path) -> PathBuf {
    state_dir.join(PANIC_FILE)
}

/// The report waiting in `state_dir`, if it reads as one.
pub fn read_pending(state_dir: &Path) -> Option<PanicReport> {
    let text = fs::read_to_string(path_in(state_dir)).ok()?;
    serde_json::from_str(&text).ok()
}

/// Write the report whole, or not at all: a fresh file renamed into place,
/// readable by the service account alone.
fn write(state_dir: &Path, report: &PanicReport) -> std::io::Result<()> {
    let body = serde_json::to_vec(report)?;
    let tmp = state_dir.join(format!("{PANIC_FILE}.{}.tmp", std::process::id()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(&body)?;
    file.sync_all()?;
    fs::rename(&tmp, path_in(state_dir))
}

/// Keep one panic, counting the one before it if still unsent.
pub fn record(state_dir: &Path, parts: PanicParts<'_>) -> std::io::Result<()> {
    let _guard = FILE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let report = report_of(parts, read_pending(state_dir).as_ref());
    write(state_dir, &report)?;
    PENDING.store(true, Ordering::SeqCst);
    Ok(())
}

/// The platform has `sent`. Remove it; a panic recorded since keeps its own
/// details and only the panics `sent` did not count.
pub fn clear_sent(state_dir: &Path, sent: &PanicReport) {
    let _guard = FILE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    match read_pending(state_dir) {
        Some(now) if now != *sent && now.count > sent.count => {
            let rest = PanicReport {
                count: now.count - sent.count,
                ..now
            };
            if write(state_dir, &rest).is_err() {
                remove(state_dir);
            }
        }
        _ => remove(state_dir),
    }
}

/// Drop whatever waits, report or not.
pub fn forget(state_dir: &Path) {
    let _guard = FILE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    remove(state_dir);
}

fn remove(state_dir: &Path) {
    let _ = fs::remove_file(path_in(state_dir));
    PENDING.store(false, Ordering::SeqCst);
}

/// Whether a report waits to be sent.
pub fn pending() -> bool {
    PENDING.load(Ordering::SeqCst)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Record every panic from here on in `state_dir`, then hand it to the hook
/// that was there before. A report left by the last run is sent too.
pub fn install(state_dir: PathBuf, agent_version: &'static str) {
    if read_pending(&state_dir).is_some() {
        PENDING.store(true, Ordering::SeqCst);
    }
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let location = info.location().map_or_else(
            || "unknown:0:0".to_string(),
            |l| format!("{}:{}:{}", l.file(), l.line(), l.column()),
        );
        let thread = std::thread::current();
        let _ = record(
            &state_dir,
            PanicParts {
                agent_version,
                location,
                // Only fixed text: a `String` payload was formatted at run time.
                message: info.payload().downcast_ref::<&'static str>().copied(),
                thread: thread.name(),
                panicked_at: unix_now(),
            },
        );
        previous(info);
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = protocol_fixture!("panic-reports.json");

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("connlog-panic-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn parts(location: &str, message: Option<&'static str>) -> PanicParts<'static> {
        PanicParts {
            agent_version: "1.35.0",
            location: location.to_string(),
            message,
            thread: Some("sampler"),
            panicked_at: 1_765_000_000,
        }
    }

    #[test]
    fn encodes_as_the_fixture() {
        let fixture: serde_json::Value = serde_json::from_str(FIXTURE).unwrap();
        let p = &fixture["encodes"]["parts"];
        let previous = PanicReport {
            count: p["count"].as_u64().unwrap() - 1,
            ..report_of(parts("a.rs:1:1", None), None)
        };
        let report = report_of(
            PanicParts {
                agent_version: p["agentVersion"].as_str().unwrap(),
                location: p["location"].as_str().unwrap().to_string(),
                message: p["message"].as_str(),
                thread: p["thread"].as_str(),
                panicked_at: p["panickedAt"].as_u64().unwrap(),
            },
            Some(&previous),
        );
        assert_eq!(
            serde_json::to_value(&report).unwrap(),
            fixture["encodes"]["upload"]
        );
    }

    #[test]
    fn every_valid_fixture_reads_back() {
        let fixture: serde_json::Value = serde_json::from_str(FIXTURE).unwrap();
        for case in fixture["valid"].as_array().unwrap() {
            let report: PanicReport = serde_json::from_value(case["upload"].clone()).unwrap();
            assert_eq!(serde_json::to_value(&report).unwrap(), case["read"]);
        }
    }

    #[test]
    fn cuts_to_the_platform_bounds() {
        let long_path = format!("{}/x.rs:12:3", "d".repeat(400));
        let long_message: &'static str = Box::leak("é".repeat(600).into_boxed_str());
        let report = report_of(
            PanicParts {
                thread: Some("\u{1F600}".repeat(40).leak()),
                ..parts(&long_path, Some(long_message))
            },
            None,
        );
        assert!(report.location.encode_utf16().count() <= LOCATION_MAX);
        assert!(report.location.ends_with("x.rs:12:3"));
        assert_eq!(
            report.message.as_deref().map(|m| m.chars().count()),
            Some(MESSAGE_MAX)
        );
        // A surrogate pair is two units: 32 emoji, never half of one.
        assert_eq!(
            report.thread.as_deref().map(|t| t.chars().count()),
            Some(32)
        );
    }

    #[test]
    fn keeps_text_printable_and_says_nothing_for_empty() {
        let report = report_of(
            PanicParts {
                thread: Some(""),
                panicked_at: 0,
                ..parts("my file.rs:1:2", Some("two\nlines"))
            },
            None,
        );
        assert_eq!(report.location, "my_file.rs:1:2");
        assert_eq!(report.message.as_deref(), Some("two?lines"));
        assert_eq!(report.thread, None);
        assert_eq!(report.panicked_at, 1);
    }

    #[test]
    fn records_counts_and_clears() {
        let dir = scratch("record");
        record(&dir, parts("a.rs:1:1", Some("first"))).unwrap();
        record(&dir, parts("b.rs:2:2", Some("second"))).unwrap();
        let sent = read_pending(&dir).unwrap();
        assert_eq!((sent.location.as_str(), sent.count), ("b.rs:2:2", 2));

        // A panic after the send keeps its own details and only its count.
        record(&dir, parts("c.rs:3:3", None)).unwrap();
        clear_sent(&dir, &sent);
        let left = read_pending(&dir).unwrap();
        assert_eq!((left.location.as_str(), left.count), ("c.rs:3:3", 1));

        clear_sent(&dir, &left);
        assert!(read_pending(&dir).is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn writes_for_the_service_account_alone() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("mode");
        record(&dir, parts("a.rs:1:1", None)).unwrap();
        let mode = fs::metadata(dir.join(PANIC_FILE))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let _ = fs::remove_dir_all(&dir);
    }
}
