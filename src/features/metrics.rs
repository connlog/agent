use anyhow::{anyhow, Context, Result};
use std::panic::{self, AssertUnwindSafe};
use std::sync::mpsc;
use std::time::Duration;
use sysinfo::{Disks, System};

pub struct SystemMetrics {
    pub hostname: String,
    pub os: String,
    pub arch: String,
    pub uptime_seconds: u64,
    pub cpu_percent: Option<f64>,
    pub cpu_peak_percent: Option<f64>,
    /// Logical CPU count. Hardware identity rather than a reading, so it is
    /// not subject to the CPU metric toggle; `None` when it cannot be read.
    pub cpu_core_count: Option<u32>,
    pub memory_used_mb: u64,
    pub memory_total_mb: u64,
    pub disk_used_mb: u64,
    pub disk_total_mb: u64,
    pub load_1m: f64,
}

impl SystemMetrics {
    /// Zero-valued sample used when [`MetricsCollector::collect`] fails.
    ///
    /// The heartbeat path falls back to this so the agent still reports
    /// liveness when `sysinfo` panics or returns garbage. Identity fields stay
    /// blank because the caller has the cached real values from
    /// [`MetricsCollector`] — callers that build a heartbeat payload override
    /// hostname/os/arch from the live collector.
    pub fn unavailable() -> Self {
        Self {
            hostname: String::new(),
            os: String::new(),
            arch: String::new(),
            uptime_seconds: 0,
            cpu_percent: None,
            cpu_peak_percent: None,
            cpu_core_count: None,
            memory_used_mb: 0,
            memory_total_mb: 0,
            disk_used_mb: 0,
            disk_total_mb: 0,
            load_1m: 0.0,
        }
    }
}

// ── /proc/stat CPU counters (Linux only) ─────────────────────────────────────
//
// We read the aggregate `cpu` line directly rather than using sysinfo's
// two-refresh-with-sleep recipe. Storing counters between heartbeats gives a
// true average over the full heartbeat interval (e.g. 10 s or 60 s) instead
// of the 200 ms sysinfo window. The first heartbeat has no previous interval,
// so CPU is unavailable until the second sample instead of pretending 0 %.

#[cfg(target_os = "linux")]
#[derive(Clone)]
struct CpuSnapshot {
    user: u64,
    nice: u64,
    system: u64,
    idle: u64,
    iowait: u64,
    irq: u64,
    softirq: u64,
    steal: u64,
}

#[cfg(target_os = "linux")]
#[derive(Clone)]
struct CpuCounters {
    aggregate: CpuSnapshot,
    cores: Vec<CpuSnapshot>,
}

#[cfg(target_os = "linux")]
impl CpuSnapshot {
    fn total(&self) -> u64 {
        self.user
            + self.nice
            + self.system
            + self.idle
            + self.iowait
            + self.irq
            + self.softirq
            + self.steal
    }

    // iowait counts as "idle" from the user's perspective.
    fn idle_total(&self) -> u64 {
        self.idle + self.iowait
    }

    /// CPU usage % relative to a previous snapshot.
    fn percent_since(&self, prev: &CpuSnapshot) -> f64 {
        let delta_total = self.total().saturating_sub(prev.total());
        let delta_idle = self.idle_total().saturating_sub(prev.idle_total());
        if delta_total == 0 {
            return 0.0;
        }
        let busy = delta_total.saturating_sub(delta_idle);
        (busy as f64 / delta_total as f64 * 100.0).clamp(0.0, 100.0)
    }
}

/// Parse CPU lines from `/proc/stat`.
/// Returns `None` on any I/O or parse error so the caller can fall back
/// gracefully.
#[cfg(target_os = "linux")]
fn read_proc_stat_cpu() -> Option<CpuCounters> {
    let content = std::fs::read_to_string("/proc/stat").ok()?;
    parse_proc_stat_cpu(&content)
}

#[cfg(target_os = "linux")]
fn parse_cpu_snapshot(line: &str) -> Option<CpuSnapshot> {
    let mut it = line.split_whitespace();
    let _label = it.next()?;
    let mut next = || it.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    Some(CpuSnapshot {
        user: next(),
        nice: next(),
        system: next(),
        idle: next(),
        iowait: next(),
        irq: next(),
        softirq: next(),
        steal: next(),
    })
}

#[cfg(target_os = "linux")]
fn parse_proc_stat_cpu(content: &str) -> Option<CpuCounters> {
    let mut aggregate = None;
    let mut cores = Vec::new();

    for line in content.lines() {
        if line.starts_with("cpu ") {
            aggregate = parse_cpu_snapshot(line);
        } else if line.starts_with("cpu") {
            let label = line.split_whitespace().next().unwrap_or_default();
            if label[3..].chars().all(|c| c.is_ascii_digit()) {
                if let Some(core) = parse_cpu_snapshot(line) {
                    cores.push(core);
                }
            }
        }
    }

    aggregate.map(|aggregate| CpuCounters { aggregate, cores })
}

#[cfg(target_os = "linux")]
fn cpu_interval_percent(prev: &CpuCounters, curr: &CpuCounters) -> (f64, f64) {
    let avg = curr.aggregate.percent_since(&prev.aggregate);
    let peak = curr
        .cores
        .iter()
        .zip(prev.cores.iter())
        .map(|(core, prev_core)| core.percent_since(prev_core))
        .reduce(f64::max)
        .unwrap_or(avg);
    (avg, peak)
}

// ── MetricsCollector ──────────────────────────────────────────────────────────

/// Reusable collector that avoids re-allocating sysinfo structures.
/// Call `new()` once at startup, then `collect()` on each sample interval.
pub struct MetricsCollector {
    sys: System,
    disks: DiskReader<(u64, u64)>,
    /// Cached identity values (never change during process lifetime)
    hostname: String,
    os: String,
    arch: String,
    /// Previous `/proc/stat` counters used to compute interval-based CPU %.
    /// On Linux this replaces sysinfo's two-refresh-with-sleep recipe.
    #[cfg(target_os = "linux")]
    prev_cpu: Option<CpuCounters>,
}

impl MetricsCollector {
    /// Cached identity values (hostname, os, arch). Populated once at
    /// construction and never mutated — safe to read on the fallback path
    /// when [`Self::collect`] fails.
    pub fn identity(&self) -> (&str, &str, &str) {
        (&self.hostname, &self.os, &self.arch)
    }

    /// Create a new collector. On Linux, the first `collect()` seeds the
    /// `/proc/stat` baseline and returns CPU as unavailable. On other platforms
    /// performs the sysinfo two-refresh baseline.
    pub fn new() -> Result<Self> {
        // Empty, not `new_all()`: that reads every process on the host and
        // keeps the list for as long as the agent runs, and nothing reads it.
        let mut sys = System::new();

        #[cfg(not(target_os = "linux"))]
        {
            // Non-Linux: sysinfo's documented two-refresh recipe is the only
            // way to get a non-zero CPU reading.
            sys.refresh_cpu_usage();
            std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL);
            sys.refresh_cpu_usage();
        }

        sys.refresh_memory();

        let disks = DiskReader::start();

        let hostname = hostname::get()
            .context("Failed to get hostname")?
            .to_string_lossy()
            .to_string();

        let os = std::env::consts::OS.to_string();
        let arch = std::env::consts::ARCH.to_string();

        #[cfg(target_os = "linux")]
        let prev_cpu = None;

        Ok(Self {
            sys,
            disks,
            hostname,
            os,
            arch,
            #[cfg(target_os = "linux")]
            prev_cpu,
        })
    }

    /// Collect current metrics. Only refreshes CPU, memory, and disks — NOT
    /// processes. This is ~10× cheaper than `System::new_all() + refresh_all()`.
    ///
    /// Internally calls [`Self::collect_inner`] inside `catch_unwind`. A panic
    /// from `sysinfo` (e.g. a syscall returning unexpected bytes on a quirky
    /// kernel) MUST NOT crash the daemon — the heartbeat loop is the agent's
    /// only job, and it has to keep beating even when metric collection is
    /// momentarily broken. The caller decides what to send (zeros, last-known,
    /// or skip-this-tick) based on the `Err`.
    pub fn collect(&mut self) -> Result<SystemMetrics> {
        // sysinfo's internal state isn't UnwindSafe, but a panic across the
        // boundary doesn't logically poison anything we care about (CPU/mem
        // refreshes are idempotent; the next tick re-refreshes from scratch).
        // AssertUnwindSafe is the documented escape hatch for this case.
        let result = panic::catch_unwind(AssertUnwindSafe(|| self.collect_inner()));
        match result {
            Ok(metrics) => Ok(metrics),
            Err(payload) => {
                let msg = panic_message(&payload);
                Err(anyhow!("metrics collection panicked: {msg}"))
            }
        }
    }

    fn collect_inner(&mut self) -> SystemMetrics {
        // ── CPU ───────────────────────────────────────────────────────────────
        //
        // Linux: compute CPU average over the full heartbeat interval from the
        // delta between the snapshot taken last cycle (or at `new()`) and a
        // fresh reading now. No sleep needed — the interval IS the heartbeat.
        //
        // Non-Linux: fall back to sysinfo's two-refresh-with-sleep recipe.
        #[cfg(target_os = "linux")]
        let (cpu_percent, cpu_core_count) = {
            let curr = read_proc_stat_cpu();
            let (avg, peak) = match (&self.prev_cpu, &curr) {
                (Some(prev), Some(c)) => {
                    let (avg, peak) = cpu_interval_percent(prev, c);
                    (Some(avg), Some(peak))
                }
                _ => (None, None),
            };
            // `/proc/stat` lists one `cpuN` line per online logical CPU, which
            // is the count the load average should be read against.
            let cores = curr
                .as_ref()
                .map(|c| c.cores.len() as u32)
                .filter(|n| *n > 0);
            self.prev_cpu = curr;
            ((avg, peak), cores)
        };

        #[cfg(not(target_os = "linux"))]
        let (cpu_percent, cpu_core_count) = {
            self.sys.refresh_cpu_usage();
            std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL);
            self.sys.refresh_cpu_usage();
            let avg = Some(self.sys.global_cpu_usage() as f64);
            let cores = u32::try_from(self.sys.cpus().len()).ok().filter(|n| *n > 0);
            ((avg, avg), cores)
        };

        // Memory needs no two-step dance. The disks are read on a thread of
        // their own (`DiskReader`): a mount that does not answer must not
        // stop the heartbeat.
        self.sys.refresh_memory();
        let (disk_total_mb, disk_used_mb) = self.disks.read();

        let uptime_seconds = System::uptime();
        let memory_total_mb = self.sys.total_memory() / 1024 / 1024;
        let memory_used_mb = self.sys.used_memory() / 1024 / 1024;

        let load_1m = read_load_1m();

        SystemMetrics {
            hostname: self.hostname.clone(),
            os: self.os.clone(),
            arch: self.arch.clone(),
            uptime_seconds,
            cpu_percent: cpu_percent.0,
            cpu_peak_percent: cpu_percent.1,
            cpu_core_count,
            memory_used_mb,
            memory_total_mb,
            disk_used_mb,
            disk_total_mb,
            load_1m,
        }
    }
}

/// How long a heartbeat waits for the disks to be read before it goes out
/// with the numbers of the last read.
pub(crate) const DISK_WAIT: Duration = Duration::from_secs(3);

/// The host's disk totals, read on a thread of their own.
///
/// Reading a mount asks its filesystem (`statvfs`), and a network mount
/// whose server is gone (NFS, CIFS) does not answer: the call blocks for
/// minutes or for good. It used to be made on the heartbeat thread, so a
/// healthy host with one dead mount stopped beating and read Down. Now the
/// heartbeat asks, waits a moment, and otherwise sends what was read last;
/// while a read is stuck no other is started, so nothing piles up behind it.
///
/// Generic over what is read: the heartbeat's (total, used) in MiB here,
/// and whatever else has to ask the mounts.
pub(crate) struct DiskReader<T> {
    ask: mpsc::Sender<()>,
    answers: mpsc::Receiver<T>,
    /// What was last read.
    last: Option<T>,
    /// A read was asked for and has not answered yet.
    waiting: bool,
    wait: Duration,
}

impl DiskReader<(u64, u64)> {
    fn start() -> Self {
        let mut disks: Option<Disks> = None;
        Self::with("disks", DISK_WAIT, move || {
            // Listed on this thread too: listing reads every mount once.
            match disks.as_mut() {
                Some(disks) => disks.refresh(),
                None => disks = Some(Disks::new_with_refreshed_list()),
            }
            disks.as_ref().map_or((0, 0), disk_usage)
        })
    }
}

impl<T: Clone + Default + Send + 'static> DiskReader<T> {
    /// A reader whose thread, `name`, runs `read` each time it is asked; a
    /// read that panics answers `T::default()`.
    pub(crate) fn with(
        name: &str,
        wait: Duration,
        mut read: impl FnMut() -> T + Send + 'static,
    ) -> Self {
        let (ask, asked) = mpsc::channel::<()>();
        let (answer, answers) = mpsc::channel();
        // A thread that cannot start leaves `ask` with no receiver: every
        // read then answers with nothing, at once.
        let _ = std::thread::Builder::new()
            .name(name.into())
            .spawn(move || {
                for () in asked {
                    let usage =
                        panic::catch_unwind(AssertUnwindSafe(&mut read)).unwrap_or_default();
                    if answer.send(usage).is_err() {
                        return;
                    }
                }
            });
        Self {
            ask,
            answers,
            last: None,
            waiting: false,
            wait,
        }
    }

    /// Fresh if the read answers in time, else as last read;
    /// `T::default()` (zeros for the totals) until one has.
    pub(crate) fn read(&mut self) -> T {
        // An earlier read that was slow may have answered since.
        while let Ok(usage) = self.answers.try_recv() {
            self.last = Some(usage);
            self.waiting = false;
        }
        if !self.waiting && self.ask.send(()).is_ok() {
            self.waiting = true;
            if let Ok(usage) = self.answers.recv_timeout(self.wait) {
                self.last = Some(usage);
                self.waiting = false;
            }
        }
        self.last.clone().unwrap_or_default()
    }
}

/// The host's storage, (total, used) in MiB.
///
/// Aggregates all "real" disks. Linux mounts the same physical device under
/// many paths (overlayfs, bind mounts, snap loop devices, docker layers,
/// etc.) and naive summing double or triple counts space. Deduped by device
/// name, pseudo and virtual filesystems skipped, so the numbers match what
/// `df -h` shows for actual storage.
fn disk_usage(disks: &Disks) -> (u64, u64) {
    let mut total = 0u64;
    let mut used = 0u64;

    let host_root = crate::platform::host_root();
    for (disk, _) in storage_mounts(disks, host_root.as_deref()) {
        let dt = disk.total_space() / 1024 / 1024;
        let da = disk.available_space() / 1024 / 1024;
        total += dt;
        used += dt.saturating_sub(da);
    }

    if total == 0 {
        // Fallback: first disk only — better than reporting zero.
        if let Some(disk) = disks.list().first() {
            let t = disk.total_space() / 1024 / 1024;
            let a = disk.available_space() / 1024 / 1024;
            (t, t.saturating_sub(a))
        } else {
            (0, 0)
        }
    } else {
        (total, used)
    }
}

/// The mounts the host's disk numbers count, in the order listed, each with
/// where it is on the host: storage only (`counts_as_storage`), and one
/// mount per device (e.g. /dev/nvme0n1p2), so the same physical device
/// mounted at several paths counts once.
pub(crate) fn storage_mounts<'a>(
    disks: &'a Disks,
    host_root: Option<&std::path::Path>,
) -> Vec<(&'a sysinfo::Disk, String)> {
    let mut seen = std::collections::HashSet::new();
    let mut mounts = Vec::new();
    for disk in disks.list() {
        let fs = disk.file_system().to_string_lossy().to_lowercase();
        let mount = disk.mount_point().to_string_lossy().to_string();
        if !counts_as_storage(&fs, &mount, host_root) {
            continue;
        }
        // Dedupe by device name (e.g. /dev/nvme0n1p2). Same physical
        // device mounted at multiple paths = count only once.
        let name = disk.name().to_string_lossy().to_string();
        let dedupe_key = if name.is_empty() { mount.clone() } else { name };
        if !seen.insert(dedupe_key) {
            continue;
        }
        let Some(on_host) = on_host_path(&mount, host_root) else {
            continue;
        };
        mounts.push((disk, on_host.into_owned()));
    }
    mounts
}

/// Where `mount` is on the host: itself, or with the host's root mounted
/// elsewhere (the Docker image, T13.1) the part under it, from `/`; `None`
/// when it is not under it.
fn on_host_path<'a>(
    mount: &'a str,
    host_root: Option<&std::path::Path>,
) -> Option<std::borrow::Cow<'a, str>> {
    match host_root {
        None => Some(std::borrow::Cow::Borrowed(mount)),
        Some(root) => std::path::Path::new(mount)
            .strip_prefix(root)
            .ok()
            .map(|rest| std::borrow::Cow::Owned(format!("/{}", rest.to_string_lossy()))),
    }
}

/// Whether a mount is storage the host's disk numbers count: not a pseudo,
/// virtual or overlay filesystem, not a snap's loop mount, not a
/// container's scratch. With the host's root mounted elsewhere (the Docker
/// image, T13.1) only what is under it counts, judged by where it is on the
/// host: the container's own `/`, `/etc/hosts` and the rest are not the
/// host's disks.
fn counts_as_storage(fs: &str, mount: &str, host_root: Option<&std::path::Path>) -> bool {
    if matches!(
        fs,
        "tmpfs"
            | "devtmpfs"
            | "overlay"
            | "overlayfs"
            | "squashfs"
            | "proc"
            | "sysfs"
            | "cgroup"
            | "cgroup2"
            | "debugfs"
            | "tracefs"
            | "fusectl"
            | "ramfs"
            | "mqueue"
            | "pstore"
            | "autofs"
            | "binfmt_misc"
            | "configfs"
            | "hugetlbfs"
            | "nsfs"
            | "rpc_pipefs"
            | "selinuxfs"
            | "securityfs"
            | "bpf"
            | "iso9660"
            | "efivarfs"
    ) {
        return false;
    }
    let Some(on_host) = on_host_path(mount, host_root) else {
        return false;
    };
    // Snap loop mounts are packaged apps, not user storage, and inflate
    // totals dramatically; docker/overlay/container scratch dirs
    // occasionally show up as named devices.
    !(on_host.starts_with("/snap/")
        || on_host.starts_with("/var/snap/")
        || on_host.starts_with("/var/lib/docker/")
        || on_host.starts_with("/var/lib/containers/")
        || on_host.starts_with("/run/"))
}

/// Read the 1-minute load average. On Linux we read `/proc/loadavg` directly
/// because the sysinfo wrapper has been observed to silently return 0.0 on
/// some hosts (likely a static-state caching quirk in older `procfs` parses).
/// `/proc/loadavg` is a tiny well-defined file:
///     `0.51 0.42 0.34 1/345 12345`
/// First field is the 1m load. On non-Linux we keep the sysinfo path.
fn read_load_1m() -> f64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(s) = std::fs::read_to_string("/proc/loadavg") {
            if let Some(first) = s.split_whitespace().next() {
                if let Ok(v) = first.parse::<f64>() {
                    return v;
                }
            }
        }
    }
    System::load_average().one
}

/// Best-effort extraction of a panic payload's message.
///
/// `catch_unwind` returns the payload as `Box<dyn Any + Send>`. The two common
/// shapes are `&'static str` (from `panic!("literal")`) and `String` (from
/// `panic!("{}", val)`); anything else collapses to `"<non-string panic>"`.
fn panic_message(payload: &Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<&'static str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "<non-string panic>".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_disk_read_that_does_not_answer_costs_a_moment_and_no_more() {
        // The first read answers; the second blocks, as a dead mount does.
        let (release, held) = mpsc::channel::<()>();
        let mut calls = 0;
        let mut reader = DiskReader::with("disks", Duration::from_millis(100), move || {
            calls += 1;
            if calls == 2 {
                let _ = held.recv();
            }
            (1000, 100 * calls)
        });
        assert_eq!(reader.read(), (1000, 100));

        let started = std::time::Instant::now();
        assert_eq!(reader.read(), (1000, 100), "the last read stands");
        assert!(started.elapsed() < Duration::from_secs(2));

        // While it is stuck no further read is asked for, and none is waited on.
        let started = std::time::Instant::now();
        assert_eq!(reader.read(), (1000, 100));
        assert!(started.elapsed() < Duration::from_millis(80));

        // The mount comes back: its answer is taken, and reads go on.
        release.send(()).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(
            reader.read(),
            (1000, 300),
            "the stuck read's answer, then a fresh one"
        );
    }

    #[test]
    fn disk_totals_are_zero_until_a_read_has_answered() {
        let (_never, held) = mpsc::channel::<()>();
        let mut reader = DiskReader::with("disks", Duration::from_millis(50), move || {
            let _ = held.recv();
            (1, 1)
        });
        assert_eq!(reader.read(), (0, 0));
    }

    #[test]
    fn storage_is_real_filesystems_on_the_host() {
        assert!(counts_as_storage("ext4", "/", None));
        assert!(counts_as_storage("xfs", "/srv", None));
        assert!(!counts_as_storage("overlay", "/", None));
        assert!(!counts_as_storage("ext4", "/snap/core/1", None));
        assert!(!counts_as_storage(
            "ext4",
            "/var/lib/docker/volumes/x",
            None
        ));

        // In the image: the host's mounts under /host, judged as the host
        // sees them; the container's own bind mounts are not the host's.
        let root = Some(std::path::Path::new("/host"));
        assert!(counts_as_storage("ext4", "/host", root));
        assert!(counts_as_storage("ext4", "/host/srv/data", root));
        assert!(!counts_as_storage("ext4", "/etc/hosts", root));
        assert!(!counts_as_storage("ext4", "/hostile", root));
        assert!(!counts_as_storage(
            "ext4",
            "/host/var/lib/docker/overlay2/a/merged",
            root
        ));
        assert!(!counts_as_storage("ext4", "/host/run/user/1000", root));
    }

    #[test]
    fn collect_returns_ok_under_normal_conditions() {
        let mut c = MetricsCollector::new().expect("collector init must work in tests");
        let metrics = c
            .collect()
            .expect("collect must succeed in a healthy test env");
        // Don't pin exact values — just sanity-check shape so a regression in
        // the panic-isolation wrapper that swallowed real data would fail here.
        assert!(!metrics.hostname.is_empty());
        assert!(!metrics.os.is_empty());
        assert!(!metrics.arch.is_empty());
        assert!(
            metrics.memory_total_mb > 0,
            "test host should report memory"
        );
    }

    /// CPU % must be unavailable on the first Linux sample because no interval
    /// delta exists yet.
    #[cfg(target_os = "linux")]
    #[test]
    fn first_linux_collect_returns_cpu_unavailable() {
        let mut c = MetricsCollector::new().expect("collector init must work in tests");
        let m = c.collect().expect("first collect");
        assert!(
            m.cpu_percent.is_none(),
            "first CPU sample should be unavailable, not a fake zero"
        );
    }

    /// The logical CPU count is hardware identity: available from the very
    /// first sample, and never zero on a running host.
    #[cfg(target_os = "linux")]
    #[test]
    fn first_linux_collect_reports_core_count() {
        let mut c = MetricsCollector::new().expect("collector init must work in tests");
        let m = c.collect().expect("first collect");
        assert!(
            m.cpu_core_count.is_some_and(|n| n > 0),
            "core count should be known from /proc/stat, got {:?}",
            m.cpu_core_count
        );
    }

    /// CPU % must be in [0, 100] and must not be NaN or infinite.
    #[test]
    fn collect_cpu_percent_is_valid() {
        let mut c = MetricsCollector::new().expect("collector init must work in tests");
        // Two calls: the second uses the snapshot stored after the first.
        let _ = c.collect().expect("first collect");
        let m = c.collect().expect("second collect");
        let cpu_percent = m
            .cpu_percent
            .expect("second collect should have interval-based CPU");
        assert!(
            cpu_percent.is_finite() && (0.0..=100.0).contains(&cpu_percent),
            "cpu_percent out of range: {}",
            cpu_percent,
        );
    }

    /// On Linux the /proc/stat reader must parse the aggregate cpu line and
    /// return non-zero counters on any real host.
    #[cfg(target_os = "linux")]
    #[test]
    fn read_proc_stat_cpu_returns_nonzero_total() {
        let snap = read_proc_stat_cpu().expect("/proc/stat must be readable in the test env");
        assert!(
            snap.aggregate.total() > 0,
            "cpu total counter must be > 0 on any running system"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parse_proc_stat_cpu_reads_aggregate_and_cores() {
        let counters = parse_proc_stat_cpu(
            "cpu  100 0 100 800 0 0 0 0 0 0\ncpu0 50 0 50 400 0 0 0 0 0 0\ncpu1 50 0 50 400 0 0 0 0 0 0\nintr 1\n",
        )
        .expect("valid proc stat");
        assert_eq!(counters.aggregate.total(), 1000);
        assert_eq!(counters.cores.len(), 2);
        assert_eq!(counters.cores[0].total(), 500);
    }

    /// Delta calculation: hand-crafted snapshots should produce the correct %.
    #[cfg(target_os = "linux")]
    #[test]
    fn cpu_snapshot_delta_calculation() {
        let prev = CpuSnapshot {
            user: 1000,
            nice: 0,
            system: 200,
            idle: 7800,
            iowait: 100,
            irq: 0,
            softirq: 0,
            steal: 0,
        };
        // Advance 1 000 ticks: 300 busy (user+system), 700 idle.
        let curr = CpuSnapshot {
            user: 1200,
            nice: 0,
            system: 300,
            idle: 8400,
            iowait: 200,
            irq: 0,
            softirq: 0,
            steal: 0,
        };
        // delta_total = 1 000, delta_idle = 700 (idle 600 + iowait 100)
        let pct = curr.percent_since(&prev);
        assert!((pct - 30.0).abs() < 0.001, "expected 30.0 %, got {pct}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cpu_interval_calculates_peak_core() {
        let prev = parse_proc_stat_cpu(
            "cpu  200 0 0 1800 0 0 0 0\ncpu0 100 0 0 900 0 0 0 0\ncpu1 100 0 0 900 0 0 0 0\n",
        )
        .expect("prev counters");
        let curr = parse_proc_stat_cpu(
            "cpu  300 0 0 2700 0 0 0 0\ncpu0 150 0 0 950 0 0 0 0\ncpu1 150 0 0 1750 0 0 0 0\n",
        )
        .expect("curr counters");

        let (avg, peak) = cpu_interval_percent(&prev, &curr);
        assert!((avg - 10.0).abs() < 0.001, "expected 10.0 %, got {avg}");
        assert!((peak - 50.0).abs() < 0.001, "expected 50.0 %, got {peak}");
    }

    /// Identical snapshots (zero delta) must not panic and must return 0.0.
    #[cfg(target_os = "linux")]
    #[test]
    fn cpu_snapshot_zero_delta_returns_zero() {
        let snap = CpuSnapshot {
            user: 5000,
            nice: 0,
            system: 1000,
            idle: 9000,
            iowait: 0,
            irq: 0,
            softirq: 0,
            steal: 0,
        };
        assert_eq!(snap.percent_since(&snap.clone()), 0.0);
    }

    #[test]
    fn panic_message_extracts_static_str() {
        let payload: Box<dyn std::any::Any + Send> = Box::new("static panic");
        assert_eq!(panic_message(&payload), "static panic");
    }

    #[test]
    fn panic_message_extracts_owned_string() {
        let payload: Box<dyn std::any::Any + Send> = Box::new(String::from("owned panic"));
        assert_eq!(panic_message(&payload), "owned panic");
    }

    #[test]
    fn panic_message_falls_back_for_unknown_payload() {
        let payload: Box<dyn std::any::Any + Send> = Box::new(42_u32);
        assert_eq!(panic_message(&payload), "<non-string panic>");
    }
}
