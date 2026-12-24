//! The security report (plan group 9, E.1 and E.2): what is exposed on this
//! host and what changed on it, every 15 minutes to
//! `POST /api/agents/security` (`application/vnd.connlog.security.v1+json`).
//!
//! It is reporting only, so it stays on under monitor only, and it never
//! changes anything on the host. Two halves, as SMART's (owner, 2026-12-18):
//!
//! * The agent, unprivileged, reads what any user may: the sockets that
//!   listen on a public or every address (`/proc/net`), the security
//!   updates apt would install and the versions they move between, the
//!   running and newest installed kernel, and whether a reboot is asked for
//!   (`exposure.rs`).
//! * `connlog-agent collect-security`, run as root by
//!   `connlog-agent-security.timer`, reads what it cannot: the SSH daemon's
//!   effective settings, the firewall, sudoers, every `authorized_keys`,
//!   cron, systemd units under `/etc`, set-uid programs, the login journal,
//!   fail2ban and CrowdSec (`root.rs`). It leaves pass or fail answers,
//!   fingerprints and counts in one file of the state directory; no file's
//!   content, log line, command line or key comment is ever in it.
//!
//! Turned off as a whole by `CONNLOG_SECURITY=false`. A login's source
//! address leaves the host only as a keyed hash root's half keeps the key
//! to, unless `CONNLOG_SHARE_LOGIN_SOURCES=true`.
//!
//! The report is sent when it differs from the last one ConnLog took, at
//! least daily, never twice within a minute (the network inventory's
//! schedule). A failed send is tried again at the next round.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use log::{info, warn};
use serde::{Deserialize, Serialize};

use crate::features::network_map::{InventorySchedule, Next, UploadOutcome};
use crate::http::ApiClient;

pub mod exposure;
pub mod firewall;
pub mod root;

/// Its line in agent.conf: whether the host sends the security report.
pub const CONF_SECURITY: &str = "CONNLOG_SECURITY";
/// Its line in agent.conf: whether a login's source address is sent as it is.
pub const CONF_SHARE_LOGIN_SOURCES: &str = "CONNLOG_SHARE_LOGIN_SOURCES";

pub const CONTENT_TYPE: &str = "application/vnd.connlog.security.v1+json";
pub const SECURITY_PATH: &str = "/api/agents/security";
/// In the agent's state directory: written by root, read by the service account.
pub const FILE: &str = "security.json";
/// How often the report is put together; root's timer runs as often.
const ROUND: Duration = Duration::from_secs(15 * 60);
/// The first round, a little after start, so a restart does not race root's timer.
const FIRST_ROUND: Duration = Duration::from_secs(90);
/// Root's file older than this is left out: its timer stopped, or was masked.
const ROOT_MAX_AGE: Duration = Duration::from_secs(60 * 60);
/// The platform's cap on a report, also root's file's.
pub const MAX_BODY_BYTES: usize = 256 * 1024;

/// One report: the agent's half, and root's when its file is fresh.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Report {
    /// Unix seconds.
    pub collected_at: u64,
    pub listeners: Vec<exposure::Listener>,
    /// The security updates waiting; none where apt is not (said as `null`,
    /// so the console tells "nothing waits" from "not reported").
    pub updates: Option<Vec<exposure::PendingUpdate>>,
    pub kernel: Option<exposure::Kernel>,
    pub reboot_required: Option<bool>,
    pub root: Option<root::RootReport>,
}

/// The agent's own state directory, never `$STATE_DIRECTORY`: root's unit
/// has one of its own, and its file belongs in the agent's.
pub fn agent_state_dir() -> PathBuf {
    match std::env::var("CONNLOG_STATE_DIR") {
        Ok(dir) if !dir.trim().is_empty() => PathBuf::from(dir),
        _ => PathBuf::from(crate::platform::STATE_DIR),
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Root's report from its file, when it is there, fresh and readable.
fn read_root(path: &Path, now: SystemTime) -> Option<root::RootReport> {
    let modified = std::fs::metadata(path).and_then(|m| m.modified()).ok()?;
    if now.duration_since(modified).unwrap_or_default() > ROOT_MAX_AGE {
        return None;
    }
    let body = std::fs::read(path).ok()?;
    if body.len() > MAX_BODY_BYTES {
        return None;
    }
    serde_json::from_slice(&body).ok()
}

/// Encode a report within the platform's cap: when it is over, root's
/// persistence items are cut from the end (they are sorted, so the same
/// host always loses the same ones) until it fits.
pub fn encode(report: &Report) -> Vec<u8> {
    let mut body = serde_json::to_vec(report).unwrap_or_default();
    if body.len() <= MAX_BODY_BYTES {
        return body;
    }
    let mut cut = report.clone();
    while body.len() > MAX_BODY_BYTES {
        let Some(root) = cut.root.as_mut().filter(|r| !r.items.is_empty()) else {
            break;
        };
        let over = body.len() - MAX_BODY_BYTES;
        // About 80 bytes an item: drop enough at once, then check again.
        let drop = (over / 80).clamp(1, root.items.len());
        root.items.truncate(root.items.len() - drop);
        root.items_cut = true;
        body = serde_json::to_vec(&cut).unwrap_or_default();
    }
    body
}

/// The security reporter's settings, read once at start.
#[derive(Debug, Clone, Copy)]
pub struct SecuritySettings {
    pub enabled: bool,
}

/// Start the reporter on its own thread with its own HTTP client, as the
/// network inventory does, so nothing here can delay a heartbeat. Linux
/// only: elsewhere none of its sources exist.
pub fn spawn(
    settings: SecuritySettings,
    endpoint: String,
    token: String,
    stop: Arc<AtomicBool>,
) -> Option<thread::JoinHandle<()>> {
    if !settings.enabled || !cfg!(target_os = "linux") {
        return None;
    }
    thread::Builder::new()
        .name("security".into())
        .spawn(move || {
            let client = match ApiClient::new(endpoint, token) {
                Ok(client) => client,
                Err(e) => {
                    warn!("Security report is off: no HTTP client ({e})");
                    return;
                }
            };
            run(&client, &stop);
        })
        .map_err(|e| warn!("Security report is off: could not start its thread ({e})"))
        .ok()
}

fn sleep_unless_stopped(stop: &AtomicBool, total: Duration) -> bool {
    let deadline = Instant::now() + total;
    while Instant::now() < deadline {
        if stop.load(Ordering::SeqCst) {
            return false;
        }
        thread::sleep(Duration::from_millis(500));
    }
    !stop.load(Ordering::SeqCst)
}

fn run(client: &ApiClient, stop: &AtomicBool) {
    if !sleep_unless_stopped(stop, FIRST_ROUND) {
        return;
    }
    let root_file = agent_state_dir().join(FILE);
    let mut reader = exposure::Reader::default();
    let mut schedule = InventorySchedule::default();
    let mut announced = false;
    loop {
        let mut wait = ROUND;
        let built = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| Report {
            collected_at: unix_now(),
            listeners: exposure::listeners(),
            updates: reader.updates(Instant::now()),
            kernel: exposure::kernel(),
            reboot_required: exposure::reboot_required(),
            root: read_root(&root_file, SystemTime::now()),
        }));
        match built {
            Ok(report) => {
                // The time alone never makes a report new.
                let mut unstamped = report.clone();
                unstamped.collected_at = 0;
                if let Some(root) = unstamped.root.as_mut() {
                    root.collected_at = 0;
                }
                let hash = sha256(&serde_json::to_vec(&unstamped).unwrap_or_default());
                match schedule.next(&hash, Instant::now(), false) {
                    Next::Upload => {
                        let body = encode(&report);
                        let result = client.upload_network(SECURITY_PATH, CONTENT_TYPE, body);
                        let outcome = UploadOutcome::of(&result);
                        schedule.record(hash, Instant::now(), outcome);
                        match (outcome, result) {
                            (UploadOutcome::Accepted, _) if !announced => {
                                announced = true;
                                info!(
                                    "✓ Security report sent: {} public listener(s){}",
                                    report.listeners.len(),
                                    if report.root.is_some() {
                                        ", with root's checks"
                                    } else {
                                        " (root's checks not set up: run `sudo connlog-agent install` again)"
                                    }
                                );
                            }
                            (UploadOutcome::Accepted, _) => {}
                            (_, Ok(_)) => info!("The platform did not take the security report"),
                            (_, Err(e)) => warn!("Security report not sent (will retry): {e}"),
                        }
                    }
                    Next::Wait(delay) => wait = delay,
                    Next::Nothing => {}
                }
            }
            Err(_) => warn!("Putting the security report together panicked; trying again later"),
        }
        if !sleep_unless_stopped(stop, wait) {
            return;
        }
    }
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The agent's half of `security-reports.json`: the fixture's report
    /// reads, and writes back, exactly as the platform pins it.
    #[test]
    fn the_fixture_s_report_round_trips() {
        let fixture: serde_json::Value =
            serde_json::from_str(protocol_fixture!("security-reports.json")).unwrap();
        for case in fixture["valid"].as_array().unwrap() {
            let report: Report = serde_json::from_value(case.clone()).unwrap();
            assert_eq!(serde_json::to_value(&report).unwrap(), *case);
        }
        assert_eq!(fixture["limits"]["max_body_bytes"], MAX_BODY_BYTES);
        assert_eq!(fixture["content_type"], CONTENT_TYPE);
        assert_eq!(fixture["path"], SECURITY_PATH);
    }

    #[test]
    fn an_oversized_report_loses_items_from_the_end_and_says_so() {
        let fixture: serde_json::Value =
            serde_json::from_str(protocol_fixture!("security-reports.json")).unwrap();
        let mut report: Report = serde_json::from_value(fixture["valid"][0].clone()).unwrap();
        let root = report.root.as_mut().unwrap();
        let item = root.items[0].clone();
        root.items = (0..5000)
            .map(|i| root::Item {
                id: format!("{}-{i:05}", item.id),
                ..item.clone()
            })
            .collect();
        let body = encode(&report);
        assert!(body.len() <= MAX_BODY_BYTES);
        let sent: Report = serde_json::from_slice(&body).unwrap();
        let root = sent.root.unwrap();
        assert!(root.items_cut);
        assert!(root.items.len() < 5000);
        assert!(root.items[0].id.ends_with("-00000"));
    }

    #[test]
    fn a_stale_or_missing_root_file_is_left_out() {
        let dir = std::env::temp_dir().join(format!("connlog-sec-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(FILE);
        assert!(read_root(&path, SystemTime::now()).is_none());
        let fixture: serde_json::Value =
            serde_json::from_str(protocol_fixture!("security-reports.json")).unwrap();
        std::fs::write(&path, fixture["valid"][0]["root"].to_string()).unwrap();
        assert!(read_root(&path, SystemTime::now()).is_some());
        let later = SystemTime::now() + ROOT_MAX_AGE + Duration::from_secs(60);
        assert!(read_root(&path, later).is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
