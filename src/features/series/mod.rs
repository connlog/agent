//! The extended metrics (docs/roadmap/metrics.md, M.1): named series beyond
//! the heartbeat's four numbers, uploaded once a minute to
//! `POST /api/agents/metrics` (`application/vnd.connlog.metrics.v1+json`).
//!
//! What it may never do is stop a heartbeat ("What may not stop the
//! heartbeat" in docs/agent-architecture.md), so:
//!
//! - it runs on a thread of its own, with its own HTTP client, and shares
//!   nothing with the heartbeat loop but the server's metric toggles, which
//!   the loop hands it after each config load;
//! - every source is panic-isolated: one that fails sends nothing that
//!   minute, the others go out;
//! - a failed upload is dropped, never queued or retried. These are trends,
//!   and the heartbeat already says the host is alive;
//! - Linux only. Elsewhere nothing is started and nothing is sent.
//!
//! Names come from a fixed catalog (`CATALOG`), the platform's own
//! (`packages/agent-protocol/fixtures/metrics-uploads.json`, which the tests
//! below hold it to); the platform stores no other name. The bounds are the
//! platform's too, and the encoder keeps every upload inside them: a series
//! it cannot send as it is is left out, never cut short.

// Elsewhere than Linux only the handle is used: nothing is read or sent.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;

use crate::heartbeat::MetricsConfig;

mod disk;
mod mem;
mod net;
mod temp;
mod units;
mod zfs;

pub const CONTENT_TYPE: &str = "application/vnd.connlog.metrics.v1+json";
pub const METRICS_PATH: &str = "/api/agents/metrics";
/// One upload a minute, whatever the heartbeat interval.
pub const INTERVAL: Duration = Duration::from_secs(60);

/// The platform's bounds (the fixture's `limits`); it answers 413 above them.
pub const MAX_SERIES: usize = 256;
pub const MAX_LABELS: usize = 4;
pub const MAX_LABEL_VALUE_BYTES: usize = 64;
pub const MAX_BODY_BYTES: usize = 65536;
pub const MAX_NAME_BYTES: usize = 64;
/// Values a Postgres `real` can hold.
pub const MAX_ABS_VALUE: f64 = 3.4e38;

/// A name the agent sends, with its one label key (none for a host-wide
/// value) and, where the catalog sets one, how many series of it an upload
/// may carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Name {
    pub name: &'static str,
    pub label: Option<&'static str>,
    pub max: Option<usize>,
}

const fn name(name: &'static str, label: Option<&'static str>, max: Option<usize>) -> Name {
    Name { name, label, max }
}

// What one host can send at most, against the budget of 30 MB per
// server-year (docs/roadmap/metrics.md §4): 8 interfaces x 4, 6 mounts x 3,
// 4 devices x 2 and memory's 3 are 61 series, 26.0 MB measured
// (`pnpm --filter @connlog/web tools:metric-storage --series 61`). From 63
// series a bucket row fits one fewer to a page: 30.0 MB, at the budget.

/// How many interfaces an upload carries: the busiest, by bytes since boot.
pub const MAX_INTERFACES: usize = 8;
/// How many mounts an upload carries: `/`, then the most bytes in use.
pub const MAX_MOUNTS: usize = 6;
/// How many block devices an upload carries: the busiest, by sectors since
/// boot.
pub const MAX_DEVICES: usize = 4;

pub const NET_RX_BYTES: Name = name("net.rx_bytes_per_s", Some("if"), Some(MAX_INTERFACES));
pub const NET_TX_BYTES: Name = name("net.tx_bytes_per_s", Some("if"), Some(MAX_INTERFACES));
pub const NET_RX_ERRORS: Name = name("net.rx_errors_per_s", Some("if"), Some(MAX_INTERFACES));
pub const NET_TX_ERRORS: Name = name("net.tx_errors_per_s", Some("if"), Some(MAX_INTERFACES));
pub const DISK_USED: Name = name("disk.used_bytes", Some("mount"), Some(MAX_MOUNTS));
pub const DISK_TOTAL: Name = name("disk.total_bytes", Some("mount"), Some(MAX_MOUNTS));
pub const DISK_INODES_USED: Name = name("disk.inodes_used_ratio", Some("mount"), Some(MAX_MOUNTS));
pub const DISK_READ_BYTES: Name = name("disk.read_bytes_per_s", Some("dev"), Some(MAX_DEVICES));
pub const DISK_WRITE_BYTES: Name = name("disk.write_bytes_per_s", Some("dev"), Some(MAX_DEVICES));
pub const MEM_AVAILABLE: Name = name("mem.available_bytes", None, None);
pub const MEM_SWAP_USED: Name = name("mem.swap_used_bytes", None, None);
pub const MEM_SWAP_TOTAL: Name = name("mem.swap_total_bytes", None, None);
/// The platform sets no cap for it; the collector sends `temp::MAX_SENSORS`.
pub const TEMP_CELSIUS: Name = name("temp.celsius", Some("sensor"), None);
pub const SYSTEMD_FAILED_UNITS: Name = name("systemd.failed_units", None, None);
pub const SYSTEMD_UNIT_FAILED: Name =
    name("systemd.unit_failed", Some("unit"), Some(units::MAX_UNITS));
pub const ZFS_POOL_HEALTH: Name = name("zfs.pool_health", Some("pool"), Some(zfs::MAX_POOLS));

/// Every name this agent sends: the platform's whole catalog.
pub const CATALOG: &[Name] = &[
    NET_RX_BYTES,
    NET_TX_BYTES,
    NET_RX_ERRORS,
    NET_TX_ERRORS,
    DISK_USED,
    DISK_TOTAL,
    DISK_INODES_USED,
    DISK_READ_BYTES,
    DISK_WRITE_BYTES,
    MEM_AVAILABLE,
    MEM_SWAP_USED,
    MEM_SWAP_TOTAL,
    TEMP_CELSIUS,
    SYSTEMD_FAILED_UNITS,
    SYSTEMD_UNIT_FAILED,
    ZFS_POOL_HEALTH,
];

// What the catalog may hold, checked as the agent compiles: names within
// the platform's length, and no more labels than a series may carry.
const _: () = {
    assert!(MAX_LABELS >= 1);
    let mut i = 0;
    while i < CATALOG.len() {
        assert!(CATALOG[i].name.len() <= MAX_NAME_BYTES);
        i += 1;
    }
};

/// One reading: a catalog name, its label's value when it has one, the
/// value in the name's unit.
#[derive(Debug, Clone, PartialEq)]
pub struct Series {
    pub name: Name,
    pub label: Option<String>,
    pub value: f64,
}

impl Series {
    pub fn new(name: Name, label: Option<String>, value: f64) -> Self {
        Self { name, label, value }
    }

    /// Whether the platform takes it as it is: a catalog name, a finite
    /// value a `real` holds, and a label exactly when the name has one, of 1
    /// to 64 bytes with no control character.
    fn sendable(&self) -> bool {
        if !CATALOG.contains(&self.name) {
            return false;
        }
        let value_ok = self.value.is_finite() && self.value.abs() <= MAX_ABS_VALUE;
        let label_ok = match (&self.name.label, &self.label) {
            (None, None) => true,
            (Some(_), Some(value)) => label_fits(value),
            _ => false,
        };
        value_ok && label_ok
    }
}

/// Whether a label value goes as it is: 1 to 64 bytes, no control
/// character. One that does not is left out, never cut short: two cut the
/// same way would be one series.
fn label_fits(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_LABEL_VALUE_BYTES
        && !value.chars().any(char::is_control)
}

#[derive(Serialize)]
struct WireUpload<'a> {
    at: u64,
    series: Vec<WireSeries<'a>>,
}

#[derive(Serialize)]
struct WireSeries<'a> {
    n: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    l: Option<BTreeMap<&'static str, &'a str>>,
    v: f64,
}

/// The upload body for `at` (unix seconds): the sendable series, each once,
/// at most each name's `max` and `MAX_SERIES` in all, in the order given,
/// and at most `MAX_BODY_BYTES` (series are dropped from the end until it
/// fits).
pub fn encode(at: u64, series: &[Series]) -> Vec<u8> {
    encode_within(at, series, MAX_BODY_BYTES)
}

fn encode_within(at: u64, series: &[Series], max_body: usize) -> Vec<u8> {
    let mut seen = HashSet::new();
    let mut per_name: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut wire = Vec::new();
    for s in series {
        if wire.len() == MAX_SERIES {
            break;
        }
        if !s.sendable() || !seen.insert((s.name.name, s.label.as_deref())) {
            continue;
        }
        let count = per_name.entry(s.name.name).or_default();
        if s.name.max.is_some_and(|max| *count >= max) {
            continue;
        }
        *count += 1;
        wire.push(WireSeries {
            n: s.name.name,
            l: s.name
                .label
                .zip(s.label.as_deref())
                .map(|(key, value)| BTreeMap::from([(key, value)])),
            v: s.value,
        });
    }
    let mut upload = WireUpload { at, series: wire };
    loop {
        // Plain numbers, strings and maps: serialising cannot fail.
        let body = serde_json::to_vec(&upload).unwrap_or_default();
        if body.len() <= max_body || upload.series.pop().is_none() {
            return body;
        }
    }
}

// ── The server's metric toggles ─────────────────────────────────────────

/// The server's metric toggles as the uploader reads them: memory off sends
/// no `mem.*`, disk off no `disk.*` of either kind. Network has no toggle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Toggles {
    pub memory: bool,
    pub disk: bool,
}

impl Toggles {
    pub fn of(metrics: &MetricsConfig) -> Self {
        Self {
            memory: metrics.memory,
            disk: metrics.disk,
        }
    }
}

#[derive(Debug)]
struct SharedToggles {
    memory: AtomicBool,
    disk: AtomicBool,
}

impl SharedToggles {
    fn new(toggles: Toggles) -> Self {
        Self {
            memory: AtomicBool::new(toggles.memory),
            disk: AtomicBool::new(toggles.disk),
        }
    }

    fn set(&self, toggles: Toggles) {
        self.memory.store(toggles.memory, Ordering::SeqCst);
        self.disk.store(toggles.disk, Ordering::SeqCst);
    }

    fn get(&self) -> Toggles {
        Toggles {
            memory: self.memory.load(Ordering::SeqCst),
            disk: self.disk.load(Ordering::SeqCst),
        }
    }
}

// ── Sources ──────────────────────────────────────────────────────────────

/// Something read once a minute for the upload. `sample` is panic-isolated
/// by the caller: a source that panics adds nothing that minute.
trait Source: Send {
    /// What the log calls it when it fails.
    fn label(&self) -> &'static str;
    fn sample(&mut self, now: std::time::Instant, toggles: Toggles, out: &mut Vec<Series>);
}

/// A per-second rate between two readings of a counter; none when it went
/// backwards (a reset, a device or interface created again) or no time
/// passed.
fn rate(now: u64, before: u64, secs: f64) -> Option<f64> {
    (now >= before && secs > 0.0).then(|| (now - before) as f64 / secs)
}

/// Every source on this host.
#[cfg(target_os = "linux")]
fn sources() -> Vec<Box<dyn Source>> {
    vec![
        Box::new(net::Net::default()),
        Box::new(disk::Mounts::default()),
        Box::new(disk::DiskIo::new()),
        Box::new(mem::Memory),
        Box::new(temp::Temperatures),
        Box::new(units::FailedUnits::default()),
        Box::new(zfs::Pools),
    ]
}

/// One minute's series from every source, each isolated from the others.
#[cfg(target_os = "linux")]
fn collect(sources: &mut [Box<dyn Source>], toggles: Toggles) -> Vec<Series> {
    let now = std::time::Instant::now();
    let mut series = Vec::new();
    for source in sources.iter_mut() {
        let mut out = Vec::new();
        let sampled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            source.sample(now, toggles, &mut out)
        }));
        match sampled {
            Ok(()) => series.append(&mut out),
            Err(_) => log::debug!("Metrics: reading {} panicked; left out", source.label()),
        }
    }
    series
}

// ── The thread ───────────────────────────────────────────────────────────

/// What the journal hears of the uploads: once when they start working,
/// once when they stop, and nothing on every minute in between, so a fleet
/// whose uploads are refused does not fill it.
#[derive(Debug, Default)]
struct UploadLog {
    working: Option<bool>,
}

impl UploadLog {
    /// What to log for this outcome, if anything at info or warn.
    fn note(
        &mut self,
        outcome: &Result<bool, crate::http::ApiError>,
        sent: usize,
    ) -> Option<String> {
        match outcome {
            Ok(_) => {
                let changed = self.working != Some(true);
                self.working = Some(true);
                changed.then(|| format!("Metrics upload working: {sent} series a minute"))
            }
            Err(e) => {
                let changed = self.working != Some(false);
                self.working = Some(false);
                if changed {
                    Some(format!(
                        "Metrics upload failed and was dropped: {e} (said again only once it works)"
                    ))
                } else {
                    log::debug!("Metrics upload failed and was dropped: {e}");
                    None
                }
            }
        }
    }
}

/// The daemon's handle on the uploader: the toggles it reads. Inert (no
/// thread) where it does not run.
pub struct MetricsUploader {
    toggles: Arc<SharedToggles>,
}

impl MetricsUploader {
    /// Start the uploader's thread, with its own HTTP client to the control
    /// plane, reading `metrics`' toggles until `set_toggles` says otherwise.
    pub fn start(
        base_url: String,
        token: String,
        stop: Arc<AtomicBool>,
        metrics: &MetricsConfig,
    ) -> Self {
        let toggles = Arc::new(SharedToggles::new(Toggles::of(metrics)));
        #[cfg(target_os = "linux")]
        {
            let shared = Arc::clone(&toggles);
            let spawned = std::thread::Builder::new()
                .name("metrics-upload".into())
                .spawn(move || run(base_url, token, stop, shared));
            if let Err(e) = spawned {
                log::warn!("Metrics upload is off: could not start its thread ({e})");
            }
        }
        #[cfg(not(target_os = "linux"))]
        drop((base_url, token, stop));
        Self { toggles }
    }

    /// The server's toggles after a config load.
    pub fn set_toggles(&self, metrics: &MetricsConfig) {
        self.toggles.set(Toggles::of(metrics));
    }
}

#[cfg(target_os = "linux")]
fn run(base_url: String, token: String, stop: Arc<AtomicBool>, toggles: Arc<SharedToggles>) {
    let client = match crate::http::ApiClient::new(base_url, token) {
        Ok(client) => client,
        Err(e) => {
            log::warn!("Metrics upload is off: no HTTP client ({e})");
            return;
        }
    };
    let mut sources = sources();
    // The counters' first reading, so the first upload has rates.
    let _ = collect(&mut sources, toggles.get());
    let mut log = UploadLog::default();
    let mut next = std::time::Instant::now() + INTERVAL;
    while !stop.load(Ordering::SeqCst) {
        let now = std::time::Instant::now();
        if now < next {
            std::thread::sleep(Duration::from_millis(500));
            continue;
        }
        // Once a minute from the start; after a stall (a suspended host),
        // one upload now and the next a minute later, never a burst.
        next = (next + INTERVAL).max(now + Duration::from_secs(1));
        let series = collect(&mut sources, toggles.get());
        let at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let body = encode(at, &series);
        let outcome = client.upload_network(METRICS_PATH, CONTENT_TYPE, body);
        if let Some(line) = log.note(&outcome, series.len()) {
            if outcome.is_ok() {
                log::info!("{line}");
            } else {
                log::warn!("{line}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    const UPLOADS: &str = protocol_fixture!("metrics-uploads.json");

    fn fixture() -> Value {
        serde_json::from_str(UPLOADS).unwrap()
    }

    fn by_name(name: &str) -> Name {
        *CATALOG
            .iter()
            .find(|n| n.name == name)
            .unwrap_or_else(|| panic!("{name} is not a name this agent sends"))
    }

    /// The series an upload's JSON carries, as the agent holds them.
    fn series_of(upload: &Value) -> Vec<Series> {
        upload["series"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| {
                let name = by_name(s["n"].as_str().unwrap());
                let label = s.get("l").map(|l| {
                    let l = l.as_object().unwrap();
                    assert_eq!(l.len(), 1);
                    let (key, value) = l.iter().next().unwrap();
                    assert_eq!(Some(key.as_str()), name.label, "{}", name.name);
                    value.as_str().unwrap().to_string()
                });
                Series::new(name, label, s["v"].as_f64().unwrap())
            })
            .collect()
    }

    fn decode(body: &[u8]) -> Value {
        serde_json::from_slice(body).unwrap()
    }

    #[test]
    fn bounds_path_and_cadence_are_the_platforms() {
        let f = fixture();
        let limits = &f["limits"];
        assert_eq!(f["path"], METRICS_PATH);
        assert_eq!(f["contentType"], CONTENT_TYPE);
        assert_eq!(f["intervalSecs"].as_u64(), Some(INTERVAL.as_secs()));
        assert_eq!(limits["maxSeries"].as_u64(), Some(MAX_SERIES as u64));
        assert_eq!(limits["maxLabels"].as_u64(), Some(MAX_LABELS as u64));
        assert_eq!(
            limits["maxLabelValueBytes"].as_u64(),
            Some(MAX_LABEL_VALUE_BYTES as u64)
        );
        assert_eq!(limits["maxBodyBytes"].as_u64(), Some(MAX_BODY_BYTES as u64));
        assert_eq!(limits["maxNameBytes"].as_u64(), Some(MAX_NAME_BYTES as u64));
        assert_eq!(limits["maxAbsValue"].as_f64(), Some(MAX_ABS_VALUE));
    }

    #[test]
    fn every_name_sent_is_in_the_platforms_catalog_with_its_labels() {
        let f = fixture();
        let catalog = f["catalog"].as_array().unwrap();
        for name in CATALOG {
            let entry = catalog
                .iter()
                .find(|e| e["name"] == name.name)
                .unwrap_or_else(|| panic!("{} is not in the catalog", name.name));
            let labels: Vec<&str> = entry["labels"]
                .as_array()
                .unwrap()
                .iter()
                .map(|l| l.as_str().unwrap())
                .collect();
            assert_eq!(
                labels,
                name.label.into_iter().collect::<Vec<_>>(),
                "{}",
                name.name
            );
            assert_eq!(
                entry.get("max").and_then(Value::as_u64),
                name.max.map(|m| m as u64),
                "{}",
                name.name
            );
            assert!(name.name.len() <= MAX_NAME_BYTES);
        }
        assert_eq!(NET_RX_BYTES.max, Some(MAX_INTERFACES));
    }

    #[test]
    fn writes_every_fixture_upload_exactly() {
        for case in fixture()["valid"].as_array().unwrap() {
            let description = case["description"].as_str().unwrap();
            let upload = &case["upload"];
            let at = upload["at"].as_u64().unwrap();
            let written = decode(&encode(at, &series_of(upload)));

            assert_eq!(written["at"], upload["at"], "{description}");
            let (ours, theirs) = (
                written["series"].as_array().unwrap(),
                upload["series"].as_array().unwrap(),
            );
            assert_eq!(ours.len(), theirs.len(), "{description}");
            for (ours, theirs) in ours.iter().zip(theirs) {
                assert_eq!(ours["n"], theirs["n"], "{description}");
                assert_eq!(ours.get("l"), theirs.get("l"), "{description}");
                // serde writes 0 as 0.0: the same number, another spelling.
                assert_eq!(ours["v"].as_f64(), theirs["v"].as_f64(), "{description}");
                let keys: Vec<&String> = ours.as_object().unwrap().keys().collect();
                let want: Vec<&String> = theirs.as_object().unwrap().keys().collect();
                assert_eq!(keys, want, "{description}");
            }
        }
    }

    #[test]
    fn never_writes_what_the_platform_refuses() {
        let long = format!("/{}", "a".repeat(64));
        let wide = format!("/éé{}", "a".repeat(60));
        assert_eq!((long.len(), wide.len()), (65, 65));
        let refused = [
            Series::new(DISK_USED, Some(long), 1.0),
            Series::new(DISK_USED, Some(wide), 1.0),
            Series::new(NET_RX_BYTES, Some(String::new()), 1.0),
            Series::new(NET_RX_BYTES, Some("eth0\n".into()), 1.0),
            Series::new(NET_RX_BYTES, None, 1.0),
            Series::new(MEM_AVAILABLE, Some("node0".into()), 1.0),
            Series::new(MEM_AVAILABLE, None, f64::NAN),
            Series::new(MEM_AVAILABLE, None, f64::INFINITY),
            Series::new(MEM_AVAILABLE, None, 1e39),
            Series::new(MEM_AVAILABLE, None, -1e39),
        ];
        let written = decode(&encode(1_795_000_000, &refused));
        assert_eq!(written["series"], Value::Array(Vec::new()));

        let at_the_edge = format!("/{}", "a".repeat(63));
        let kept = decode(&encode(
            1_795_000_000,
            &[
                Series::new(DISK_USED, Some(at_the_edge), 1.0),
                Series::new(MEM_AVAILABLE, None, 3.4e38),
            ],
        ));
        assert_eq!(kept["series"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn a_series_goes_once_and_each_name_within_its_max() {
        let mut series = vec![
            Series::new(DISK_USED, Some("/".into()), 10.0),
            Series::new(DISK_USED, Some("/".into()), 20.0),
        ];
        for i in 0..20 {
            series.push(Series::new(NET_RX_BYTES, Some(format!("eth{i}")), 1.0));
        }
        let written = decode(&encode(1, &series));
        let written = written["series"].as_array().unwrap();
        assert_eq!(written[0]["v"].as_f64(), Some(10.0));
        assert_eq!(written.len(), 1 + MAX_INTERFACES);
        assert_eq!(written.last().unwrap()["l"]["if"], "eth7");
    }

    /// The most series one host sends while nothing is wrong, for its bucket
    /// rows to stay at 30 MB a server-year: 63 to 74 series fit six rows to a
    /// page, 30.0 MB measured (`tools:metric-storage`, docs/roadmap/metrics.md
    /// §4); from about 86 it is 35 MB.
    const BUDGET_SERIES: usize = 74;

    #[test]
    fn a_host_sends_at_most_72_series_while_nothing_is_failed() {
        // A failed unit's flag is there only while the unit is failed (and a
        // few minutes after): what a host carries day in, day out is the rest.
        let most: usize = CATALOG
            .iter()
            .filter(|n| **n != SYSTEMD_UNIT_FAILED)
            .map(|n| {
                if *n == TEMP_CELSIUS {
                    temp::MAX_SENSORS
                } else {
                    n.max.unwrap_or(1)
                }
            })
            .sum();
        assert_eq!(most, 8 * 4 + 6 * 3 + 4 * 2 + 3 + 6 + 1 + 4);
        assert!(most <= BUDGET_SERIES, "{most} series break the budget");
    }

    #[test]
    fn an_upload_holds_at_most_256_series_and_64_kib() {
        // Every name 300 times, each label at its longest: more than any
        // host has.
        let many: Vec<Series> = CATALOG
            .iter()
            .flat_map(|name| {
                (0..300).map(|i| {
                    let label = name.label.map(|_| format!("/{i:0>63}"));
                    Series::new(*name, label, 1e12 + f64::from(i))
                })
            })
            .collect();
        let body = encode(1_795_000_000, &many);
        assert!(body.len() <= MAX_BODY_BYTES);
        let written = decode(&body)["series"].as_array().unwrap().len();
        assert!(written <= MAX_SERIES);
        // A name with a cap is held to it; temperatures, which the platform
        // does not cap, fill what is left of the upload and no more.
        assert_eq!(written, MAX_SERIES);
        let named = |name: Name| {
            decode(&body)["series"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|s| s["n"] == name.name)
                .count()
        };
        assert_eq!(named(NET_RX_BYTES), MAX_INTERFACES);
        assert_eq!(named(MEM_AVAILABLE), 1);

        // Over the byte bound, series go from the end until it fits.
        let body = encode_within(1_795_000_000, &many, 2048);
        assert!(body.len() <= 2048);
        let kept = decode(&body)["series"].as_array().unwrap().len();
        assert!(kept > 0 && kept < written);
        assert_eq!(
            decode(&body)["series"][0]["l"]["if"],
            format!("/{:0>63}", 0)
        );
    }

    #[test]
    fn rates_are_per_second_and_never_from_a_counter_that_went_back() {
        assert_eq!(rate(1_600, 1_000, 60.0), Some(10.0));
        assert_eq!(rate(1_000, 1_000, 60.0), Some(0.0));
        assert_eq!(rate(10, 1_000, 60.0), None);
        assert_eq!(rate(1_600, 1_000, 0.0), None);
    }

    #[test]
    fn the_log_says_once_when_uploads_start_and_stop_working() {
        let mut log = UploadLog::default();
        let failed = || {
            Err(crate::http::ApiError::HttpError {
                status: 404,
                message: "Not found".into(),
            })
        };
        assert!(log.note(&failed(), 3).is_some());
        assert!(log.note(&failed(), 3).is_none());
        assert!(log.note(&Ok(true), 3).is_some());
        assert!(log.note(&Ok(false), 3).is_none());
        assert!(log.note(&failed(), 3).is_some());
    }

    #[test]
    fn the_toggles_follow_the_server_config() {
        let shared = SharedToggles::new(Toggles {
            memory: true,
            disk: true,
        });
        shared.set(Toggles {
            memory: false,
            disk: true,
        });
        assert_eq!(
            shared.get(),
            Toggles {
                memory: false,
                disk: true
            }
        );
    }
}
