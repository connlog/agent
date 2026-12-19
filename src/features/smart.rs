//! Disk health from SMART (plan J.9 and J.10): what each drive says of
//! itself, as hardware health on the server's page and an incident when a
//! drive is failing.
//!
//! Reading SMART takes root (an ATA pass-through or an NVMe admin command),
//! and the agent runs unprivileged. So the work is split (owner's decision,
//! 2026-12-18):
//!
//! * `connlog-agent collect-smart`, run as root by `connlog-agent-smart.timer`
//!   every 30 minutes, runs `smartctl --json` on each drive `smartctl
//!   --scan-open` finds and saves the answers, unchanged, as one file in the
//!   state directory, owned like the directory. It reads nothing from the
//!   service account and sends nothing anywhere.
//! * The agent, unprivileged, reads that file when it changes, turns each
//!   drive into a hardware component and posts them to
//!   `/api/agents/hardware-health` with the source `smart`.
//!
//! `-n standby` leaves a sleeping disk asleep: it is skipped that round, and
//! the platform keeps what it said last. No `smartctl` (smartmontools not
//! installed) means no file, and nothing is sent.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime};

use log::{info, warn};
use ring::digest;
use serde_json::{Map, Value};

use crate::features::bmc::{HardwareComponent, HardwareHealthReport, Health, PlatformReporter};

/// In the state directory: written by root, read by the service account.
pub const FILE: &str = "smart.json";
/// The source the platform files these drives under.
pub const SOURCE: &str = "smart";
/// More drives than this on one host are left out (the platform takes 256
/// components a report; a host this size reads its drives from a BMC).
const MAX_DRIVES: usize = 32;
/// One drive's answer; `smartctl -x` on a large SAS disk is under 100 KiB.
/// Root's half runs on Linux only, so these two exist there only (a
/// FreeBSD build refuses what it never uses).
#[cfg(target_os = "linux")]
const MAX_ANSWER_BYTES: u64 = 1024 * 1024;
/// A sleeping disk answers at once; a dying one can hang on every command.
#[cfg(target_os = "linux")]
const DRIVE_TIMEOUT: Duration = Duration::from_secs(60);
/// How often the agent looks whether the file changed.
const LOOK_EVERY: Duration = Duration::from_secs(60);

// ── Root's half ────────────────────────────────────────────────

/// `connlog-agent collect-smart` (root, from `connlog-agent-smart.service`):
/// every drive's `smartctl --json` answer, saved where the agent reads it.
#[cfg(target_os = "linux")]
pub fn run_collect() -> anyhow::Result<()> {
    use crate::features::command::answer_within;

    if !crate::platform::is_admin() {
        anyhow::bail!("collect-smart runs as root, from connlog-agent-smart.service");
    }
    let Some((_, scan)) = answer_within(
        "smartctl",
        &["--scan-open", "--json"],
        DRIVE_TIMEOUT,
        MAX_ANSWER_BYTES,
    ) else {
        // No smartctl: nothing to save, and an old file would go on being
        // read as current.
        let _ = std::fs::remove_file(
            crate::features::heartbeat_telemetry::default_state_dir().join(FILE),
        );
        return Ok(());
    };
    let answers: Vec<Value> = scanned_devices(&scan)
        .iter()
        .take(MAX_DRIVES)
        .filter_map(|(name, kind)| {
            let (_, out) = answer_within(
                "smartctl",
                &["--json", "-x", "-n", "standby", "-d", kind, name],
                DRIVE_TIMEOUT,
                MAX_ANSWER_BYTES,
            )?;
            serde_json::from_str(&out).ok()
        })
        .collect();
    let body = serde_json::to_vec(&answers)?;
    let dir = crate::features::heartbeat_telemetry::default_state_dir();
    crate::features::postmortem::write_owned_like_dir(&dir, FILE, &body)?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn run_collect() -> anyhow::Result<()> {
    Ok(())
}

/// The devices `smartctl --scan-open --json` lists, with the type it opened
/// each with (`sat`, `nvme`, `megaraid,0`…), in its order. Linux only, as
/// root's half is, but tested everywhere: it is plain parsing.
#[cfg(any(target_os = "linux", test))]
fn scanned_devices(scan: &str) -> Vec<(String, String)> {
    let Ok(doc) = serde_json::from_str::<Value>(scan) else {
        return Vec::new();
    };
    doc.get("devices")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|device| {
            let name = device.get("name")?.as_str()?;
            let kind = device.get("type")?.as_str()?;
            // smartctl's own words, but they become arguments: a device path
            // and a type, nothing that could read as an option.
            let plain = |s: &str| {
                !s.is_empty()
                    && !s.starts_with('-')
                    && s.chars()
                        .all(|c| c.is_ascii_alphanumeric() || "/_,.-:+".contains(c))
            };
            (name.starts_with("/dev/") && plain(name) && plain(kind))
                .then(|| (name.to_string(), kind.to_string()))
        })
        .collect()
}

// ── The agent's half ───────────────────────────────────────────

/// The ATA attributes that count sectors in trouble, by id.
const REALLOCATED: u64 = 5;
const PENDING: u64 = 197;
const UNCORRECTABLE: u64 = 198;

/// NVMe's critical warning bit for temperature alone: a hot drive is a
/// warning, every other bit (spare, reliability, read only, backup) is a
/// drive that is failing.
const NVME_TEMPERATURE_WARNING: u64 = 0x02;

fn number(doc: &Value, path: &[&str]) -> Option<u64> {
    path.iter()
        .try_fold(doc, |at, key| at.get(key))
        .and_then(Value::as_u64)
}

fn text<'a>(doc: &'a Value, path: &[&str]) -> Option<&'a str> {
    path.iter()
        .try_fold(doc, |at, key| at.get(key))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

struct AtaCounts {
    reallocated: Option<u64>,
    pending: Option<u64>,
    uncorrectable: Option<u64>,
    /// An attribute below its threshold now: SMART's own failure prediction.
    failing_now: bool,
}

fn ata_counts(doc: &Value) -> AtaCounts {
    let table = doc
        .pointer("/ata_smart_attributes/table")
        .and_then(Value::as_array);
    let raw = |id: u64| {
        table?
            .iter()
            .find(|row| row.get("id").and_then(Value::as_u64) == Some(id))
            .and_then(|row| number(row, &["raw", "value"]))
    };
    let failing_now = table
        .into_iter()
        .flatten()
        .any(|row| row.get("when_failed").and_then(Value::as_str) == Some("now"));
    AtaCounts {
        reallocated: raw(REALLOCATED),
        pending: raw(PENDING),
        uncorrectable: raw(UNCORRECTABLE),
        failing_now,
    }
}

/// A stable key for the drive that does not carry its serial: the platform
/// keeps one row a drive, under this key, across renames (`sda` today,
/// `sdb` after a reboot).
fn drive_key(doc: &Value, device: &str) -> String {
    let id = match (text(doc, &["model_name"]), text(doc, &["serial_number"])) {
        (Some(model), Some(serial)) => format!("{model}|{serial}"),
        _ => format!("device|{device}"),
    };
    let input = format!("connlog-smart|{id}");
    let hash = digest::digest(&digest::SHA256, input.as_bytes());
    let hex: String = hash.as_ref()[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("smart:{hex}")
}

/// One drive's `smartctl --json -x` answer as a hardware component; none
/// for an answer without SMART (a disk asleep, a USB bridge that hides it).
pub(crate) fn drive_component(doc: &Value, include_identifiers: bool) -> Option<HardwareComponent> {
    let device = text(doc, &["device", "name"])?;
    let passed = doc
        .pointer("/smart_status/passed")
        .and_then(Value::as_bool)?;
    let name = device.strip_prefix("/dev/").unwrap_or(device).to_string();
    let nvme = doc.get("nvme_smart_health_information_log");
    let ata = ata_counts(doc);
    let media_errors = nvme.and_then(|log| number(log, &["media_errors"]));
    let critical_warning = nvme
        .and_then(|log| number(log, &["critical_warning"]))
        .unwrap_or(0);

    // SMART's verdict is a prediction: the drive still works. The console
    // calls a predicted failure "Predicted to fail", and keeps "Failed" for
    // what NVMe says is already broken (spare used up, read only, reliability
    // degraded).
    let failure_predicted = !passed || ata.failing_now;
    let health = if critical_warning & !NVME_TEMPERATURE_WARNING != 0 {
        Health::Critical
    } else if failure_predicted
        || critical_warning != 0
        || ata.pending.unwrap_or(0) > 0
        || ata.uncorrectable.unwrap_or(0) > 0
        || media_errors.unwrap_or(0) > 0
    {
        // Sectors the drive could not read: data at risk now, whatever the
        // drive's own verdict.
        Health::Warning
    } else {
        Health::Ok
    };

    let mut attributes = Map::new();
    let mut put = |key: &str, value: Option<Value>| {
        if let Some(value) = value {
            attributes.insert(key.to_string(), value);
        }
    };
    put("source", Some(SOURCE.into()));
    put("device", Some(name.clone().into()));
    put("model", text(doc, &["model_name"]).map(Into::into));
    if include_identifiers {
        put(
            "serial_number",
            text(doc, &["serial_number"]).map(Into::into),
        );
    }
    put(
        "protocol",
        text(doc, &["device", "protocol"]).map(Into::into),
    );
    let capacity =
        number(doc, &["user_capacity", "bytes"]).or_else(|| number(doc, &["nvme_total_capacity"]));
    put("capacity_bytes", capacity.map(Into::into));
    let media = if nvme.is_some() {
        Some("SSD")
    } else {
        number(doc, &["rotation_rate"]).map(|rpm| if rpm == 0 { "SSD" } else { "HDD" })
    };
    put("media_type", media.map(Into::into));
    put(
        "temperature_celsius",
        number(doc, &["temperature", "current"]).map(Into::into),
    );
    put(
        "power_on_hours",
        number(doc, &["power_on_time", "hours"]).map(Into::into),
    );
    let used = nvme.and_then(|log| number(log, &["percentage_used"]));
    put(
        "media_life_left_percent",
        used.map(|used| 100u64.saturating_sub(used).into()),
    );
    put("reallocated_sectors", ata.reallocated.map(Into::into));
    put("pending_sectors", ata.pending.map(Into::into));
    put("uncorrectable_sectors", ata.uncorrectable.map(Into::into));
    put("media_errors", media_errors.map(Into::into));

    Some(HardwareComponent {
        component_type: "drive",
        component_key: drive_key(doc, device),
        name,
        health,
        state: None,
        failure_predicted,
        attributes,
    })
}

/// Every drive in the file root saved, in its order.
pub(crate) fn drives_in(body: &str, include_identifiers: bool) -> Vec<HardwareComponent> {
    serde_json::from_str::<Vec<Value>>(body)
        .unwrap_or_default()
        .iter()
        .take(MAX_DRIVES)
        .filter_map(|doc| drive_component(doc, include_identifiers))
        .collect()
}

fn modified(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

/// Start the reader: inert on a host where nothing ever writes the file
/// (no timer, no smartctl), at the cost of one `stat` a minute.
pub fn spawn(
    stop: Arc<AtomicBool>,
    platform_endpoint: String,
    token: String,
    include_identifiers: bool,
) -> Option<thread::JoinHandle<()>> {
    let path = crate::features::heartbeat_telemetry::default_state_dir().join(FILE);
    thread::Builder::new()
        .name("smart".to_string())
        .spawn(move || run(&stop, &path, &platform_endpoint, token, include_identifiers))
        .ok()
}

fn run(
    stop: &AtomicBool,
    path: &PathBuf,
    platform_endpoint: &str,
    token: String,
    include_identifiers: bool,
) {
    let reporter = match PlatformReporter::new(platform_endpoint, token) {
        Ok(reporter) => reporter,
        Err(e) => {
            warn!("SMART reader not started: {e:#}");
            return;
        }
    };
    let mut sent: Option<SystemTime> = None;
    let mut announced = false;
    while !stop.load(Ordering::SeqCst) {
        let changed = modified(path).filter(|at| sent != Some(*at));
        if let Some(at) = changed {
            let drives = std::fs::read_to_string(path)
                .map(|body| drives_in(&body, include_identifiers))
                .unwrap_or_default();
            if drives.is_empty() {
                sent = Some(at);
            } else {
                if !announced {
                    info!("✓ SMART disk health: {} drive(s) read", drives.len());
                    announced = true;
                }
                let report = HardwareHealthReport {
                    source: SOURCE,
                    collected_at_unix_ms: at
                        .duration_since(SystemTime::UNIX_EPOCH)
                        .map_or(0, |d| d.as_millis().min(u64::MAX as u128) as u64),
                    components: drives,
                };
                match reporter.send(&report) {
                    Ok(()) => sent = Some(at),
                    // Tried again at the next look: the file has not changed
                    // for the agent until ConnLog has it.
                    Err(e) => warn!("SMART report not sent (will retry): {e:#}"),
                }
            }
        }
        let deadline = std::time::Instant::now() + LOOK_EVERY;
        while std::time::Instant::now() < deadline {
            if stop.load(Ordering::SeqCst) {
                return;
            }
            thread::sleep(Duration::from_millis(500));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ata(passed: bool, rows: Value) -> Value {
        json!({
            "device": { "name": "/dev/sda", "protocol": "ATA" },
            "model_name": "WDC WD40EFRX-68N32N0",
            "serial_number": "WD-WCC7K1234567",
            "user_capacity": { "bytes": 4000787030016u64 },
            "rotation_rate": 5400,
            "smart_status": { "passed": passed },
            "temperature": { "current": 34 },
            "power_on_time": { "hours": 31337 },
            "ata_smart_attributes": { "table": rows },
        })
    }

    fn row(id: u64, raw: u64, when_failed: &str) -> Value {
        json!({ "id": id, "raw": { "value": raw }, "when_failed": when_failed })
    }

    fn nvme(passed: bool, critical_warning: u64, media_errors: u64, used: u64) -> Value {
        json!({
            "device": { "name": "/dev/nvme0", "protocol": "NVMe" },
            "model_name": "Samsung SSD 980 PRO 1TB",
            "serial_number": "S5GXNF0R123456",
            "nvme_total_capacity": 1000204886016u64,
            "smart_status": { "passed": passed },
            "temperature": { "current": 41 },
            "nvme_smart_health_information_log": {
                "critical_warning": critical_warning,
                "percentage_used": used,
                "media_errors": media_errors,
            },
        })
    }

    #[test]
    fn a_healthy_hdd_is_ok_with_what_it_counts() {
        let doc = ata(
            true,
            json!([row(5, 0, ""), row(197, 0, ""), row(198, 0, "")]),
        );
        let drive = drive_component(&doc, false).unwrap();
        assert_eq!(drive.name, "sda");
        assert!(matches!(drive.health, Health::Ok));
        assert!(!drive.failure_predicted);
        assert_eq!(drive.attributes["media_type"], "HDD");
        assert_eq!(drive.attributes["capacity_bytes"], 4000787030016u64);
        assert_eq!(drive.attributes["temperature_celsius"], 34);
        assert_eq!(drive.attributes["source"], "smart");
        assert!(!drive.attributes.contains_key("serial_number"));
        assert!(drive.component_key.starts_with("smart:"));
        assert!(!drive.component_key.contains("WCC7"));
    }

    #[test]
    fn reallocated_sectors_alone_are_shown_but_not_a_warning() {
        let doc = ata(true, json!([row(5, 8, "")]));
        let drive = drive_component(&doc, false).unwrap();
        assert!(matches!(drive.health, Health::Ok));
        assert_eq!(drive.attributes["reallocated_sectors"], 8);
    }

    #[test]
    fn unreadable_sectors_are_a_warning() {
        for doc in [
            ata(true, json!([row(197, 2, "")])),
            ata(true, json!([row(198, 1, "")])),
        ] {
            assert!(matches!(
                drive_component(&doc, false).unwrap().health,
                Health::Warning
            ));
        }
    }

    #[test]
    fn a_failed_verdict_or_attribute_is_a_predicted_failure() {
        for doc in [
            ata(false, json!([])),
            ata(true, json!([row(5, 3000, "now")])),
        ] {
            let drive = drive_component(&doc, false).unwrap();
            assert!(matches!(drive.health, Health::Warning));
            assert!(drive.failure_predicted);
        }
        // Failed once, fine now: history, not a prediction.
        let past = drive_component(&ata(true, json!([row(194, 60, "past")])), false).unwrap();
        assert!(matches!(past.health, Health::Ok));
    }

    #[test]
    fn nvme_wear_errors_and_warnings() {
        let fine = drive_component(&nvme(true, 0, 0, 7), true).unwrap();
        assert!(matches!(fine.health, Health::Ok));
        assert_eq!(fine.name, "nvme0");
        assert_eq!(fine.attributes["media_life_left_percent"], 93);
        assert_eq!(fine.attributes["media_type"], "SSD");
        assert_eq!(fine.attributes["serial_number"], "S5GXNF0R123456");

        let worn_out = drive_component(&nvme(true, 0, 0, 120), false).unwrap();
        assert_eq!(worn_out.attributes["media_life_left_percent"], 0);

        let hot = drive_component(&nvme(true, 0x02, 0, 7), false).unwrap();
        assert!(matches!(hot.health, Health::Warning));
        let errors = drive_component(&nvme(true, 0, 3, 7), false).unwrap();
        assert!(matches!(errors.health, Health::Warning));
        let spare_low = drive_component(&nvme(true, 0x01, 0, 7), false).unwrap();
        assert!(matches!(spare_low.health, Health::Critical));
    }

    #[test]
    fn a_drive_keeps_its_key_when_its_name_changes() {
        let mut doc = ata(true, json!([]));
        let first = drive_component(&doc, false).unwrap().component_key;
        doc["device"]["name"] = "/dev/sdb".into();
        assert_eq!(drive_component(&doc, false).unwrap().component_key, first);
    }

    #[test]
    fn an_answer_without_smart_is_no_drive() {
        let asleep = json!({ "device": { "name": "/dev/sdc" }, "smartctl": { "exit_status": 2 } });
        assert!(drive_component(&asleep, false).is_none());
        let body = serde_json::to_string(&json!([asleep, ata(true, json!([]))])).unwrap();
        assert_eq!(drives_in(&body, false).len(), 1);
        assert!(drives_in("not json", false).is_empty());
    }

    /// The agent's half of `hardware-health-reports.json`: the saved file in,
    /// exactly the report's components out.
    #[test]
    fn the_saved_file_gives_the_fixture_s_report() {
        let fixture: Value =
            serde_json::from_str(protocol_fixture!("hardware-health-reports.json")).unwrap();
        let saved = serde_json::to_string(&fixture["saved"]).unwrap();
        let report = HardwareHealthReport {
            source: SOURCE,
            collected_at_unix_ms: fixture["report"]["collected_at_unix_ms"].as_u64().unwrap(),
            components: drives_in(&saved, false),
        };
        assert_eq!(serde_json::to_value(&report).unwrap(), fixture["report"]);
    }

    #[test]
    fn the_scan_gives_only_plain_device_paths() {
        let scan = r#"{"devices":[
            {"name":"/dev/sda","type":"sat"},
            {"name":"/dev/bus/0","type":"megaraid,1"},
            {"name":"/dev/nvme0","type":"nvme"},
            {"name":"--help","type":"sat"},
            {"name":"/dev/sdx","type":"-x"},
            {"name":"/dev/sd y","type":"sat"}
        ]}"#;
        assert_eq!(
            scanned_devices(scan),
            vec![
                ("/dev/sda".into(), "sat".into()),
                ("/dev/bus/0".into(), "megaraid,1".into()),
                ("/dev/nvme0".into(), "nvme".into()),
            ]
        );
        assert!(scanned_devices("{}").is_empty());
    }
}
