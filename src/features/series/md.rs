//! Software RAID health (J.11): each md array as the kernel says it in
//! `/proc/mdstat`, readable without privilege and without running `mdadm`.
//! A host without md has no arrays in the file (or no file) and sends
//! nothing, which the console shows as no arrays, never as healthy ones.
//!
//! The value is on ZFS's scale (`zfs.rs`), so one incident reads both: 0
//! healthy, 1 degraded (a member missing or failed, or a rebuild onto a new
//! disk under way: it works, on less redundancy), 2 failed (inactive: it
//! does not). A scheduled `check` or `resync` of a healthy array, or a
//! reshape, is not degraded.

use super::zfs::{DEGRADED, FAILED, HEALTHY};
use super::MAX_LABEL_VALUE_BYTES;

pub(super) const MDSTAT: &str = "/proc/mdstat";

/// Every array in an mdstat text with its health, in the file's order.
pub(super) fn arrays_in(mdstat: &str) -> Vec<(String, f64)> {
    let mut arrays: Vec<(String, f64)> = Vec::new();
    for line in mdstat.lines() {
        if let Some((name, rest)) = array_line(line) {
            arrays.push((name.to_string(), first_health(rest)));
        } else if let Some((_, health)) = arrays.last_mut() {
            *health = health.max(detail_health(line));
        }
    }
    arrays
}

/// `md0 : active raid1 sdb1[1] sda1[0](F)`: the array's name and the rest.
fn array_line(line: &str) -> Option<(&str, &str)> {
    let (name, rest) = line.split_once(" : ")?;
    let name = name.trim();
    let named = name.starts_with("md")
        && !name.chars().any(|c| c.is_whitespace() || c.is_control())
        && name.len() <= MAX_LABEL_VALUE_BYTES;
    named.then_some((name, rest))
}

/// From the array's own line: inactive is failed, a failed member degraded.
fn first_health(rest: &str) -> f64 {
    if rest.trim_start().starts_with("inactive") {
        FAILED
    } else if rest.contains("(F)") {
        DEGRADED
    } else {
        HEALTHY
    }
}

/// From a line under the array: `[2/1] [U_]` (fewer members up than it
/// has) and a `recovery` or `rebuild` under way are degraded.
fn detail_health(line: &str) -> f64 {
    let line = line.trim();
    if line.contains("recovery =") || line.contains("rebuild =") {
        return DEGRADED;
    }
    for part in line.split_whitespace() {
        let Some(counts) = part.strip_prefix('[').and_then(|p| p.strip_suffix(']')) else {
            continue;
        };
        let Some((want, have)) = counts.split_once('/') else {
            continue;
        };
        if let (Ok(want), Ok(have)) = (want.parse::<u32>(), have.parse::<u32>()) {
            return if have < want { DEGRADED } else { HEALTHY };
        }
    }
    HEALTHY
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIXED: &str = "Personalities : [raid1] [raid6] [raid5] [raid4] [raid0]
md3 : active raid0 sdg1[1] sdf1[0]
      1953260544 blocks super 1.2 512k chunks

md2 : inactive sde1[0](S)
      976630464 blocks super 1.2

md1 : active raid5 sdd1[3] sdc1[1] sdb1[0]
      1953260544 blocks super 1.2 level 5, 512k chunk, algorithm 2 [3/2] [UU_]
      [=>...................]  recovery =  8.5% (83063936/976630272) finish=95.1min speed=156582K/sec
      bitmap: 2/8 pages [8KB], 65536KB chunk

md0 : active raid1 sdb2[1](F) sda2[0]
      523264 blocks super 1.2 [2/1] [U_]

md4 : active raid1 sdi1[1] sdh1[0]
      976630464 blocks super 1.2 [2/2] [UU]
      [==>..................]  check = 12.6% (123456/976630464) finish=80.1min speed=180000K/sec

unused devices: <none>
";

    #[test]
    fn reads_each_array_as_how_far_from_healthy() {
        assert_eq!(
            arrays_in(MIXED),
            [
                ("md3".to_string(), HEALTHY),
                ("md2".to_string(), FAILED),
                ("md1".to_string(), DEGRADED),
                ("md0".to_string(), DEGRADED),
                ("md4".to_string(), HEALTHY),
            ]
        );
    }

    #[test]
    fn a_host_without_md_sends_nothing() {
        assert!(arrays_in("Personalities : \nunused devices: <none>\n").is_empty());
        assert!(arrays_in("").is_empty());
    }

    #[test]
    fn a_clean_mirror_is_healthy_and_a_bare_count_line_is_not_misread() {
        let text = "md127 : active (auto-read-only) raid1 sdb[1] sda[0]\n      100 blocks super 1.2 [2/2] [UU]\n";
        assert_eq!(arrays_in(text), [("md127".to_string(), HEALTHY)]);
    }
}
