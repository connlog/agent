//! ZFS pool health: each imported pool's state as OpenZFS (0.8 and later)
//! says it in `/proc/spl/kstat/zfs/<pool>/state`, readable without privilege
//! and without running `zpool`. A host without ZFS has no such directory and
//! sends nothing, which the console shows as no pools, never as healthy ones.
//!
//! The value is how far from healthy: 0 `ONLINE`, 1 `DEGRADED` (it works, on
//! less redundancy), 2 anything else (`FAULTED`, `UNAVAIL`, `SUSPENDED`,
//! `REMOVED`, `OFFLINE`: it does not). Sent with the software RAID arrays,
//! within one cap (`arrays.rs`).

use std::path::Path;

use super::MAX_LABEL_VALUE_BYTES;

pub(super) const KSTAT: &str = "/proc/spl/kstat/zfs";

pub(super) const HEALTHY: f64 = 0.0;
pub(super) const DEGRADED: f64 = 1.0;
pub(super) const FAILED: f64 = 2.0;

/// A `state` file's one word as a value.
pub(super) fn health(state: &str) -> Option<f64> {
    match state.trim() {
        "" => None,
        "ONLINE" => Some(HEALTHY),
        "DEGRADED" => Some(DEGRADED),
        _ => Some(FAILED),
    }
}

/// Every pool under `dir` with its health; a directory without a `state`
/// file is one of the module's own tables, not a pool.
pub(super) fn pools_in(dir: &Path) -> Vec<(String, f64)> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let state = std::fs::read_to_string(entry.path().join("state")).ok()?;
            (name.len() <= MAX_LABEL_VALUE_BYTES && !name.chars().any(char::is_control))
                .then_some(())?;
            Some((name, health(&state)?))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("connlog-zfs-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn pool(dir: &Path, name: &str, state: &str) {
        std::fs::create_dir_all(dir.join(name)).unwrap();
        std::fs::write(dir.join(name).join("state"), state).unwrap();
    }

    #[test]
    fn reads_each_state_as_how_far_from_healthy() {
        assert_eq!(health("ONLINE\n"), Some(HEALTHY));
        assert_eq!(health("DEGRADED\n"), Some(DEGRADED));
        for state in ["FAULTED", "UNAVAIL", "SUSPENDED", "REMOVED", "OFFLINE"] {
            assert_eq!(health(state), Some(FAILED), "{state}");
        }
        assert_eq!(health("\n"), None);
    }

    #[test]
    fn finds_the_pools_and_passes_by_the_modules_own_tables() {
        let dir = temp_dir("pools");
        pool(&dir, "rpool", "ONLINE\n");
        pool(&dir, "tank", "DEGRADED\n");
        // `arcstats`, `dbgmsg` and the like are files; a directory without
        // a state is not a pool either.
        std::fs::write(dir.join("arcstats"), "13 1 0x01 ...").unwrap();
        std::fs::create_dir_all(dir.join("not-a-pool")).unwrap();

        let mut pools = pools_in(&dir);
        pools.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(
            pools,
            [
                ("rpool".to_string(), HEALTHY),
                ("tank".to_string(), DEGRADED)
            ]
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_host_without_zfs_has_no_pools() {
        assert!(pools_in(Path::new("/nonexistent/zfs")).is_empty());
    }
}
