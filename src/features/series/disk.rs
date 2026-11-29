//! Disk use per mount and I/O per block device (M.4), readable without
//! privilege.
//!
//! - **Mounts:** the ones the heartbeat's disk total counts
//!   (`metrics::storage_mounts`: storage only, one per device), with their
//!   path on the host as the label, at most `MAX_MOUNTS`: `/` first, then
//!   those with the most bytes in use (a Proxmox host's ZFS datasets, one
//!   per container, are each a mount). Read with `statvfs` on a thread of
//!   their own (`DiskReader`): a network mount whose server is gone blocks
//!   the call, and that must cost this upload a moment, not the uploader
//!   its minute. Used is total less what is available, as in the total.
//! - **I/O:** `/proc/diskstats`, whole devices only (a `/sys/block` entry
//!   with a `device`: no partitions, loop, ram, zram, device-mapper or md
//!   devices, so nothing is counted twice), at most `MAX_DEVICES`, those
//!   with the most sectors moved since boot. Sectors are 512 bytes,
//!   whatever the device.

use std::collections::HashMap;
use std::time::Instant;

use super::{
    label_fits, rate, Series, DISK_INODES_USED, DISK_READ_BYTES, DISK_TOTAL, DISK_USED,
    DISK_WRITE_BYTES, MAX_DEVICES, MAX_MOUNTS,
};
// Only the Linux sources implement them; elsewhere they would be unused.
#[cfg(target_os = "linux")]
use super::{Source, Toggles};

/// `/proc/diskstats` counts 512-byte sectors on every device.
const SECTOR_BYTES: f64 = 512.0;

// ── Mounts ───────────────────────────────────────────────────────────────

/// One mount as `statvfs` saw it.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct MountUsage {
    mount: String,
    total: u64,
    used: u64,
    inodes_used_ratio: Option<f64>,
}

impl MountUsage {
    fn series(&self, out: &mut Vec<Series>) {
        let label = || Some(self.mount.clone());
        out.push(Series::new(DISK_USED, label(), self.used as f64));
        out.push(Series::new(DISK_TOTAL, label(), self.total as f64));
        if let Some(ratio) = self.inodes_used_ratio {
            out.push(Series::new(DISK_INODES_USED, label(), ratio));
        }
    }
}

/// What `statvfs` says of a filesystem, in the counts it gives.
#[derive(Debug, Clone, Copy)]
pub(super) struct FsStats {
    blocks: u64,
    available: u64,
    fragment: u64,
    files: u64,
    files_free: u64,
}

impl FsStats {
    /// Total and used bytes, used as total less available (what the
    /// heartbeat's total does), and the share of inodes in use; none on a
    /// filesystem that has no inode count (btrfs says 0).
    fn usage(&self, mount: String) -> MountUsage {
        let total = self.blocks.saturating_mul(self.fragment);
        let available = self.available.saturating_mul(self.fragment);
        let inodes_used_ratio = (self.files > 0)
            .then(|| self.files.saturating_sub(self.files_free) as f64 / self.files as f64);
        MountUsage {
            mount,
            total,
            used: total.saturating_sub(available),
            inodes_used_ratio,
        }
    }
}

/// `statvfs(2)` on `path`; none when it fails.
#[cfg(target_os = "linux")]
fn statvfs(path: &std::path::Path) -> Option<FsStats> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: `path` is NUL-terminated and outlives the call, and a zeroed
    // `statvfs` is a valid place for the kernel to write the answer.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(path.as_ptr(), &mut st) } != 0 {
        return None;
    }
    let fragment = if st.f_frsize > 0 {
        st.f_frsize
    } else {
        st.f_bsize
    };
    Some(FsStats {
        blocks: st.f_blocks as u64,
        available: st.f_bavail as u64,
        fragment: fragment as u64,
        files: st.f_files as u64,
        files_free: st.f_ffree as u64,
    })
}

/// The mounts an upload carries, each with its path on the host: those that
/// can be sent under their own name, `/` first and then the most bytes in
/// use (`used`), at most `MAX_MOUNTS`. A set that holds still from minute to
/// minute, and keeps the mounts that are filling.
pub(super) fn busiest_mounts<T>(
    mut mounts: Vec<(T, String)>,
    used: impl Fn(&T) -> u64,
) -> Vec<(T, String)> {
    // A path too long for a label is left out before the cap, not after.
    mounts.retain(|(_, on_host)| label_fits(on_host));
    mounts.sort_by(|(a, path_a), (b, path_b)| {
        (path_a != "/")
            .cmp(&(path_b != "/"))
            .then(used(b).cmp(&used(a)))
            .then(path_a.cmp(path_b))
    });
    mounts.truncate(MAX_MOUNTS);
    mounts
}

/// The mounts the total counts, as `busiest_mounts` picks them. On the
/// reader's thread: `statvfs` may block.
#[cfg(target_os = "linux")]
fn read_mounts(disks: &sysinfo::Disks, host_root: Option<&std::path::Path>) -> Vec<MountUsage> {
    let mounts = crate::features::metrics::storage_mounts(disks, host_root);
    busiest_mounts(mounts, |disk| {
        disk.total_space().saturating_sub(disk.available_space())
    })
    .into_iter()
    .filter_map(|(disk, on_host)| statvfs(disk.mount_point()).map(|fs| fs.usage(on_host)))
    .collect()
}

/// The mounts source. Its reader thread starts the first time the disk
/// metrics are on.
#[cfg(target_os = "linux")]
#[derive(Default)]
pub(super) struct Mounts {
    reader: Option<crate::features::metrics::DiskReader<Vec<MountUsage>>>,
}

#[cfg(target_os = "linux")]
impl Mounts {
    fn reader() -> crate::features::metrics::DiskReader<Vec<MountUsage>> {
        let mut disks: Option<sysinfo::Disks> = None;
        crate::features::metrics::DiskReader::with(
            "disk-mounts",
            crate::features::metrics::DISK_WAIT,
            move || {
                // Listed again each minute, so a mount made since is read.
                match disks.as_mut() {
                    Some(disks) => disks.refresh_list(),
                    None => disks = Some(sysinfo::Disks::new_with_refreshed_list()),
                }
                let host_root = crate::platform::host_root();
                disks
                    .as_ref()
                    .map(|disks| read_mounts(disks, host_root.as_deref()))
                    .unwrap_or_default()
            },
        )
    }
}

#[cfg(target_os = "linux")]
impl Source for Mounts {
    fn label(&self) -> &'static str {
        "the mounts (statvfs)"
    }

    fn sample(&mut self, _now: Instant, toggles: Toggles, out: &mut Vec<Series>) {
        if !toggles.disk {
            return;
        }
        let reader = self.reader.get_or_insert_with(Self::reader);
        for mount in reader.read() {
            mount.series(out);
        }
    }
}

// ── I/O per block device ─────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct IoCounters {
    read_sectors: u64,
    write_sectors: u64,
}

impl IoCounters {
    fn moved(&self) -> u64 {
        self.read_sectors.saturating_add(self.write_sectors)
    }
}

/// Each device's sector counters. A line is `major minor name reads
/// reads_merged sectors_read ms_reading writes writes_merged
/// sectors_written ...`.
pub(super) fn parse_diskstats(text: &str) -> Vec<(String, IoCounters)> {
    text.lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 10 {
                return None;
            }
            Some((
                fields[2].to_string(),
                IoCounters {
                    read_sectors: fields[5].parse().ok()?,
                    write_sectors: fields[9].parse().ok()?,
                },
            ))
        })
        .collect()
}

/// A whole device: listed in `/sys/block` with a `device` behind it.
/// Partitions are not listed there; loop, ram, zram, device-mapper and md
/// devices have no `device`.
#[cfg(target_os = "linux")]
fn is_whole_device(name: &str) -> bool {
    !name.is_empty()
        && !name.contains('/')
        && std::path::Path::new("/sys/block")
            .join(name)
            .join("device")
            .exists()
}

/// The I/O source: the last reading, so the next one gives rates.
pub(super) struct DiskIo {
    last: Option<(Instant, HashMap<String, IoCounters>)>,
    whole_device: fn(&str) -> bool,
}

impl DiskIo {
    #[cfg(target_os = "linux")]
    pub(super) fn new() -> Self {
        Self::with(is_whole_device)
    }

    pub(super) fn with(whole_device: fn(&str) -> bool) -> Self {
        Self {
            last: None,
            whole_device,
        }
    }

    /// The series for one reading of `/proc/diskstats` taken at `now`.
    pub(super) fn sample_text(&mut self, text: &str, now: Instant, out: &mut Vec<Series>) {
        let mut devices: Vec<(String, IoCounters)> = parse_diskstats(text)
            .into_iter()
            .filter(|(name, _)| label_fits(name) && (self.whole_device)(name))
            .collect();
        devices.sort_by(|(a, ca), (b, cb)| cb.moved().cmp(&ca.moved()).then(a.cmp(b)));
        if let Some((then, before)) = &self.last {
            let secs = now.saturating_duration_since(*then).as_secs_f64();
            for (name, c) in devices.iter().take(MAX_DEVICES) {
                let Some(b) = before.get(name) else {
                    continue;
                };
                for (series, now_value, before_value) in [
                    (DISK_READ_BYTES, c.read_sectors, b.read_sectors),
                    (DISK_WRITE_BYTES, c.write_sectors, b.write_sectors),
                ] {
                    if let Some(sectors) = rate(now_value, before_value, secs) {
                        out.push(Series::new(
                            series,
                            Some(name.clone()),
                            sectors * SECTOR_BYTES,
                        ));
                    }
                }
            }
        }
        self.last = Some((now, devices.into_iter().collect()));
    }
}

#[cfg(target_os = "linux")]
impl Source for DiskIo {
    fn label(&self) -> &'static str {
        "/proc/diskstats"
    }

    fn sample(&mut self, now: Instant, toggles: Toggles, out: &mut Vec<Series>) {
        // Off means not read: back on, the first minute has no rates.
        if !toggles.disk {
            self.last = None;
            return;
        }
        match std::fs::read_to_string("/proc/diskstats") {
            Ok(text) => self.sample_text(&text, now, out),
            Err(_) => self.last = None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn line(name: &str, read: u64, written: u64) -> String {
        format!("   8       0 {name} 100 0 {read} 50 200 0 {written} 70 0 120 120 0 0 0 0 0 0\n")
    }

    fn whole(name: &str) -> bool {
        name == "sda" || (name.starts_with("nvme") && !name.contains('p')) || name.starts_with("vd")
    }

    fn value(out: &[Series], name: &str, dev: &str) -> Option<f64> {
        out.iter()
            .find(|s| s.name.name == name && s.label.as_deref() == Some(dev))
            .map(|s| s.value)
    }

    #[test]
    fn reads_sectors_read_and_written() {
        let text = format!(
            "{}{}   7 0 loop0 1 2\n",
            line("sda", 2048, 4096),
            line("sda1", 1, 2)
        );
        assert_eq!(
            parse_diskstats(&text),
            vec![
                (
                    "sda".to_string(),
                    IoCounters {
                        read_sectors: 2048,
                        write_sectors: 4096
                    }
                ),
                (
                    "sda1".to_string(),
                    IoCounters {
                        read_sectors: 1,
                        write_sectors: 2
                    }
                ),
            ],
            "a line with too few fields is left out"
        );
    }

    #[test]
    fn rates_are_bytes_a_second_of_whole_devices_only() {
        let start = Instant::now();
        let mut io = DiskIo::with(whole);
        let mut out = Vec::new();
        let reading = |r: u64, w: u64| {
            format!(
                "{}{}{}{}",
                line("sda", r, w),
                line("sda1", r, w),
                line("dm-0", r, w),
                line("loop0", r, w)
            )
        };
        io.sample_text(&reading(1_000, 1_000), start, &mut out);
        assert!(out.is_empty(), "no rates from a first reading");

        io.sample_text(
            &reading(1_120, 1_000),
            start + Duration::from_secs(60),
            &mut out,
        );
        assert_eq!(value(&out, "disk.read_bytes_per_s", "sda"), Some(1024.0));
        assert_eq!(value(&out, "disk.write_bytes_per_s", "sda"), Some(0.0));
        assert_eq!(
            out.len(),
            2,
            "partitions, device-mapper and loop are left out"
        );
    }

    #[test]
    fn a_counter_that_went_back_gives_no_rate_that_minute() {
        let start = Instant::now();
        let mut io = DiskIo::with(whole);
        let mut out = Vec::new();
        io.sample_text(&line("vda", 5_000, 5_000), start, &mut out);
        io.sample_text(
            &line("vda", 10, 5_120),
            start + Duration::from_secs(60),
            &mut out,
        );
        assert_eq!(value(&out, "disk.read_bytes_per_s", "vda"), None);
        assert_eq!(value(&out, "disk.write_bytes_per_s", "vda"), Some(1024.0));
    }

    #[test]
    fn at_most_4_devices_the_busiest_since_boot() {
        let start = Instant::now();
        let reading = |scale: u64| -> String {
            (0..20u64)
                .map(|i| line(&format!("vd{i}"), (i + 1) * 100 * scale, 0))
                .collect()
        };
        let mut io = DiskIo::with(whole);
        let mut out = Vec::new();
        io.sample_text(&reading(1), start, &mut out);
        io.sample_text(&reading(2), start + Duration::from_secs(60), &mut out);
        let mut devices: Vec<&str> = out.iter().filter_map(|s| s.label.as_deref()).collect();
        devices.dedup();
        assert_eq!(MAX_DEVICES, 4);
        assert_eq!(devices, ["vd19", "vd18", "vd17", "vd16"]);
    }

    #[test]
    fn at_most_6_mounts_root_first_then_the_most_in_use() {
        // A Proxmox host on ZFS: its root, and a dataset per container.
        let gib = 1 << 30;
        let mut mounts = vec![(5 * gib, "/".to_string())];
        for ct in 100..130u64 {
            let path = format!("/rpool/data/subvol-{ct}-disk-0");
            mounts.push(((ct - 90) * gib, path));
        }
        mounts.push((u64::MAX, format!("/{}", "a".repeat(64))));
        let picked: Vec<String> = busiest_mounts(mounts, |used| *used)
            .into_iter()
            .map(|(_, path)| path)
            .collect();
        assert_eq!(MAX_MOUNTS, 6);
        assert_eq!(
            picked,
            [
                "/",
                "/rpool/data/subvol-129-disk-0",
                "/rpool/data/subvol-128-disk-0",
                "/rpool/data/subvol-127-disk-0",
                "/rpool/data/subvol-126-disk-0",
                "/rpool/data/subvol-125-disk-0",
            ],
            "a path too long for a label never takes a place"
        );

        // Fewer than the cap: all of them, ties by path.
        let few = vec![(0, "/var".to_string()), (0, "/boot".to_string())];
        let picked: Vec<String> = busiest_mounts(few, |used| *used)
            .into_iter()
            .map(|(_, path)| path)
            .collect();
        assert_eq!(picked, ["/boot", "/var"]);
    }

    #[test]
    fn a_mount_is_its_use_its_size_and_its_inodes_in_use() {
        let fs = FsStats {
            blocks: 1_000,
            available: 250,
            fragment: 4096,
            files: 800,
            files_free: 600,
        };
        let mut out = Vec::new();
        fs.usage("/var".into()).series(&mut out);
        assert_eq!(
            out,
            vec![
                Series::new(DISK_USED, Some("/var".into()), 3_072_000.0),
                Series::new(DISK_TOTAL, Some("/var".into()), 4_096_000.0),
                Series::new(DISK_INODES_USED, Some("/var".into()), 0.25),
            ]
        );

        // btrfs has no inode count: no ratio, not a made-up zero.
        let mut out = Vec::new();
        FsStats { files: 0, ..fs }
            .usage("/".into())
            .series(&mut out);
        assert_eq!(out.len(), 2);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reads_this_hosts_root_and_devices() {
        let root = statvfs(std::path::Path::new("/")).expect("statvfs on / works");
        let usage = root.usage("/".into());
        assert!(usage.total > 0 && usage.used <= usage.total);

        let mut io = DiskIo::new();
        let mut out = Vec::new();
        let toggles = Toggles {
            memory: true,
            disk: true,
        };
        let start = Instant::now();
        io.sample(start, toggles, &mut out);
        io.sample(start + Duration::from_secs(1), toggles, &mut out);
        for s in &out {
            assert!(s.value >= 0.0, "{s:?}");
            assert!(is_whole_device(s.label.as_deref().unwrap()), "{s:?}");
        }

        // Disk metrics off: nothing read, nothing sent.
        let mut out = Vec::new();
        let off = Toggles {
            memory: true,
            disk: false,
        };
        io.sample(start + Duration::from_secs(2), off, &mut out);
        Mounts::default().sample(start, off, &mut out);
        assert!(out.is_empty());
    }
}
