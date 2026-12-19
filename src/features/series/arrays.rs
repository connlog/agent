//! Disk arrays (J.11): ZFS pools (`zfs.rs`) and software RAID arrays
//! (`md.rs`) as one source, so the two share one cap: at most
//! [`MAX_ARRAYS`] series between them, the worst first, then by name, and
//! the same ones minute after minute. A healthy array left out never hides a
//! broken one, and a host's upload stays within its budget whatever mix of
//! pools and arrays it has.

use std::path::Path;
use std::time::Instant;

use super::{md, zfs, Name, Series, Source, Toggles, MD_ARRAY_HEALTH, ZFS_POOL_HEALTH};

/// How many pools and arrays an upload names together: the platform's cap
/// for each name.
pub const MAX_ARRAYS: usize = 4;

/// One minute's series from both readings.
pub(super) fn series_of(
    pools: Vec<(String, f64)>,
    arrays: Vec<(String, f64)>,
    out: &mut Vec<Series>,
) {
    let mut all: Vec<(Name, String, f64)> = pools
        .into_iter()
        .map(|(name, value)| (ZFS_POOL_HEALTH, name, value))
        .chain(
            arrays
                .into_iter()
                .map(|(name, value)| (MD_ARRAY_HEALTH, name, value)),
        )
        .collect();
    all.sort_by(|a, b| b.2.total_cmp(&a.2).then_with(|| a.1.cmp(&b.1)));
    for (name, label, value) in all.into_iter().take(MAX_ARRAYS) {
        out.push(Series::new(name, Some(label), value));
    }
}

/// The disk array source.
pub(super) struct Arrays;

impl Source for Arrays {
    fn label(&self) -> &'static str {
        "disk arrays"
    }

    fn sample(&mut self, _now: Instant, toggles: Toggles, out: &mut Vec<Series>) {
        // An array is disks: the server's disk toggle turns it off with them.
        if !toggles.disk {
            return;
        }
        let mdstat = std::fs::read_to_string(md::MDSTAT).unwrap_or_default();
        series_of(
            zfs::pools_in(Path::new(zfs::KSTAT)),
            md::arrays_in(&mdstat),
            out,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::features::series::zfs::{DEGRADED, FAILED, HEALTHY};

    #[test]
    fn pools_and_arrays_share_the_cap_the_worst_first() {
        let pools = vec![
            ("rpool".to_string(), HEALTHY),
            ("tank".to_string(), DEGRADED),
        ];
        let arrays = vec![
            ("md0".to_string(), HEALTHY),
            ("md1".to_string(), FAILED),
            ("md2".to_string(), HEALTHY),
        ];
        let mut out = Vec::new();
        series_of(pools, arrays, &mut out);
        let named: Vec<(&str, String, f64)> = out
            .iter()
            .map(|s| (s.name.name, s.label.clone().unwrap_or_default(), s.value))
            .collect();
        assert_eq!(
            named,
            [
                ("md.array_health", "md1".to_string(), FAILED),
                ("zfs.pool_health", "tank".to_string(), DEGRADED),
                ("md.array_health", "md0".to_string(), HEALTHY),
                ("md.array_health", "md2".to_string(), HEALTHY),
            ]
        );
    }

    #[test]
    fn a_host_without_either_sends_nothing() {
        let mut out = Vec::new();
        series_of(Vec::new(), Vec::new(), &mut out);
        assert!(out.is_empty());
    }
}
