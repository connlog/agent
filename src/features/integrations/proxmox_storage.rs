//! Proxmox VE's storage and backups (agent 1.33.0): each storage on each
//! node with its use, each node's ZFS pools with their health, the guests no
//! backup job covers, the backup runs that failed in the last week, and each
//! guest's newest backup.
//!
//! All of it is read with the same `PVEAuditor` token as the guests:
//! `cluster/resources` needs nothing more than the guests do,
//! `cluster/backup-info/not-backed-up`, a node's `disks/zfs`, every node's
//! tasks and their logs need `Sys.Audit`, a storage's `content`
//! `Datastore.Audit`, and the role has both. A token made with less reads
//! the guests all the same: what it cannot read is sent as null, which the
//! console says as "not readable", never as "none".
//!
//! Each guest's newest backup comes first from the logs of the node's recent
//! `vzdump` runs (L.29). A storage's content listing answers that token with
//! no backups at all: Proxmox shows a backup volume only to a token with
//! `Datastore.Allocate`, or `Datastore.AllocateSpace` and `VM.Backup`
//! (`PVE::Storage::check_volume_access`, which the listing applies to each
//! volume and skips one that fails), and an auditor has neither. The listing
//! stays as a second source for a token that can see the volumes.
//!
//! Built from Proxmox's published API (`/api2/json`); the responses in the
//! tests are written from that documentation, not taken from a cluster.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::Value;

use super::proxmox::{Api, Usage};
use super::values::{flag, name_of};

/// `PROXMOX_MAX_*` in the protocol.
pub const MAX_STORAGES: usize = 1024;
pub const MAX_ZFS_POOLS: usize = 256;
pub const MAX_BACKUP_FAILURES: usize = 256;
pub const MAX_CONTENT: usize = 16;
/// `PROXMOX_WORD_MAX` in the protocol.
const WORD_MAX: usize = 32;
/// `PROXMOX_BACKUP_FAILURE_DAYS` in the protocol.
pub const FAILURE_WINDOW_SECS: u64 = 7 * 86_400;
/// Failed runs asked of each node; a node failing more than this a week
/// says enough with this many.
const FAILURES_PER_NODE: usize = 64;
/// Listing a backup storage can be slow (a Proxmox Backup Server datastore
/// is asked through the node), so the runs' logs and the listings together
/// stop after this. What was not read by then is not known, and the newest
/// backups are not sent.
const LISTING_BUDGET: Duration = Duration::from_secs(60);
/// The newest `vzdump` runs whose logs are read on each node. A daily job
/// on a node is a month of them; a guest backed up only before that reads
/// as having none, unless a storage listing shows it.
const RUNS_PER_NODE: usize = 32;
/// The line vzdump writes to its task log for each guest it backed up, a
/// container included (`PVE/VZDump.pm`): `INFO: Finished Backup of VM 100
/// (00:01:23)`. It carries no time; the run's end is an upper bound.
const FINISHED: &str = "Finished Backup of VM ";
/// The line that opens a run's log, with the run's options:
/// `INFO: starting new backup job: vzdump 100 --storage pbs --mode snapshot`.
const STARTING: &str = "starting new backup job: vzdump ";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Storage {
    pub node: String,
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub shared: bool,
    pub active: bool,
    pub content: Vec<String>,
    pub usage: Usage,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ZfsPool {
    pub node: String,
    pub name: String,
    pub health: String,
    pub usage: Usage,
    pub frag_pct: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LatestBackup {
    pub vmid: u32,
    pub at: u64,
    /// None when a run's log does not name its storage (a `vzdump` run by
    /// hand without `--storage`).
    pub storage: Option<String>,
}

/// A finished `vzdump` run, as a node's task list gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    pub upid: String,
    pub end: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BackupFailure {
    pub node: String,
    pub at: u64,
    pub vmid: Option<u32>,
}

/// Each list is `None` when it could not be read.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Backups {
    pub uncovered: Option<Vec<u32>>,
    pub latest: Option<Vec<LatestBackup>>,
    pub failures: Option<Vec<BackupFailure>>,
}

/// A short word Proxmox uses (a storage's type, a content kind, a pool's
/// health): letters, digits, `-` and `_`, at most `WORD_MAX`.
fn word(value: &str) -> Option<String> {
    let value = value.trim();
    let ok = !value.is_empty()
        && value.len() <= WORD_MAX
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'));
    ok.then(|| value.to_string())
}

/// A guest id as Proxmox gives them: 100 and up.
fn vmid(value: &Value) -> Option<u32> {
    let id = match value {
        Value::String(text) => text.trim().parse::<u64>().ok()?,
        other => other.as_u64()?,
    };
    u32::try_from(id).ok().filter(|id| *id >= 100)
}

fn bytes(value: &Value) -> u64 {
    value.as_u64().unwrap_or(0)
}

/// The storages in `cluster/resources`, one entry per node each is on.
pub fn parse_storages(resources: &Value) -> Vec<Storage> {
    let entries = resources.as_array().map(Vec::as_slice).unwrap_or_default();
    let mut storages: Vec<Storage> = entries
        .iter()
        .filter(|e| e["type"] == "storage")
        .filter_map(|e| {
            Some(Storage {
                node: name_of(&e["node"])?,
                name: name_of(&e["storage"])?,
                kind: e["plugintype"]
                    .as_str()
                    .and_then(word)
                    .unwrap_or_else(|| "unknown".into()),
                shared: flag(&e["shared"]),
                active: e["status"] == "available",
                content: e["content"]
                    .as_str()
                    .unwrap_or_default()
                    .split(',')
                    .filter_map(word)
                    .take(MAX_CONTENT)
                    .collect(),
                usage: Usage {
                    used: bytes(&e["disk"]),
                    total: bytes(&e["maxdisk"]),
                },
            })
        })
        .collect();
    storages.sort_by(|a, b| (&a.node, &a.name).cmp(&(&b.node, &b.name)));
    storages.truncate(MAX_STORAGES);
    storages
}

/// A node's `disks/zfs`: its pools, their health and use.
pub fn parse_zfs(node: &str, data: &Value) -> Vec<ZfsPool> {
    let entries = data.as_array().map(Vec::as_slice).unwrap_or_default();
    entries
        .iter()
        .filter_map(|e| {
            Some(ZfsPool {
                node: node.to_string(),
                name: name_of(&e["name"])?,
                health: e["health"].as_str().and_then(word)?,
                usage: Usage {
                    used: bytes(&e["alloc"]),
                    total: bytes(&e["size"]),
                },
                frag_pct: e["frag"]
                    .as_u64()
                    .and_then(|f| u8::try_from(f).ok())
                    .filter(|f| *f <= 100),
            })
        })
        .collect()
}

/// `cluster/backup-info/not-backed-up`: the guests no job covers.
pub fn parse_uncovered(data: &Value) -> Vec<u32> {
    let entries = data.as_array().map(Vec::as_slice).unwrap_or_default();
    let ids: BTreeSet<u32> = entries.iter().filter_map(|e| vmid(&e["vmid"])).collect();
    ids.into_iter().collect()
}

/// A node's failed `vzdump` tasks. A run for one guest names it in the
/// task's `id`; a job's run for many leaves it empty. Its status, Proxmox's
/// own words, is never sent: it can carry a path or a host name.
pub fn parse_failures(node: &str, data: &Value) -> Vec<BackupFailure> {
    let entries = data.as_array().map(Vec::as_slice).unwrap_or_default();
    entries
        .iter()
        .filter(|e| e["type"] == "vzdump" && e["status"].as_str().is_some_and(|s| s != "OK"))
        .filter_map(|e| {
            Some(BackupFailure {
                node: node.to_string(),
                at: e["starttime"].as_u64()?,
                vmid: vmid(&e["id"]),
            })
        })
        .take(FAILURES_PER_NODE)
        .collect()
}

/// A node's finished `vzdump` runs, newest first as Proxmox lists them,
/// failed ones included: a job that failed for one guest still backed up the
/// rest. A UPID is put into the next request's path, so one with anything
/// but the characters Proxmox writes into them is left out.
pub fn parse_runs(data: &Value) -> Vec<Run> {
    let entries = data.as_array().map(Vec::as_slice).unwrap_or_default();
    entries
        .iter()
        .filter(|e| e["type"] == "vzdump")
        .filter_map(|e| {
            let upid = e["upid"].as_str()?;
            let ok = upid.starts_with("UPID:")
                && upid.len() <= 256
                && upid.chars().all(|c| {
                    c.is_ascii_alphanumeric() || matches!(c, ':' | '@' | '.' | '_' | '-' | '!')
                });
            let end = e["endtime"].as_u64()?;
            ok.then(|| Run {
                upid: upid.to_string(),
                end,
            })
        })
        .take(RUNS_PER_NODE)
        .collect()
}

/// A run's log (`[{n, t}]`): the guests it finished, each with the run's end
/// and the storage its options name, merged into `newest`.
pub fn merge_run_log(run: &Run, data: &Value, newest: &mut BTreeMap<u32, LatestBackup>) {
    let lines: Vec<&str> = data
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .filter_map(|line| line["t"].as_str())
        .collect();
    let storage = lines.iter().find_map(|line| {
        let options = &line[line.find(STARTING)? + STARTING.len()..];
        let mut words = options.split_whitespace();
        words.find(|w| *w == "--storage")?;
        name_of(&Value::from(words.next()?))
    });
    for line in lines {
        let Some(at) = line.find(FINISHED) else {
            continue;
        };
        let rest = &line[at + FINISHED.len()..];
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        let Some(id) = vmid(&Value::from(digits)) else {
            continue;
        };
        remember(newest, id, run.end, storage.clone());
    }
}

/// Keeps `at` as the guest's newest backup unless a newer one is known.
fn remember(newest: &mut BTreeMap<u32, LatestBackup>, vmid: u32, at: u64, storage: Option<String>) {
    if newest.get(&vmid).is_none_or(|known| known.at < at) {
        newest.insert(vmid, LatestBackup { vmid, at, storage });
    }
}

/// A storage's `content?content=backup`: each guest's newest backup on it,
/// merged into `newest`.
pub fn merge_backup_content(storage: &str, data: &Value, newest: &mut BTreeMap<u32, LatestBackup>) {
    let entries = data.as_array().map(Vec::as_slice).unwrap_or_default();
    for e in entries {
        let (Some(id), Some(at)) = (vmid(&e["vmid"]), e["ctime"].as_u64()) else {
            continue;
        };
        remember(newest, id, at, Some(storage.to_string()));
    }
}

/// Every online node's ZFS pools; `None` when no node's could be read.
pub fn read_zfs(api: &dyn Api, online: &[&str]) -> Option<Vec<ZfsPool>> {
    let mut read_any = false;
    let mut pools = Vec::new();
    for node in online {
        if let Ok(data) = api.get(&format!("/nodes/{node}/disks/zfs")) {
            read_any = true;
            pools.extend(parse_zfs(node, &data));
        }
    }
    pools.truncate(MAX_ZFS_POOLS);
    read_any.then_some(pools)
}

/// The cluster's backups, from the storages already read. `now` in Unix
/// seconds.
pub fn read_backups(api: &dyn Api, online: &[&str], storages: &[Storage], now: u64) -> Backups {
    let uncovered = api
        .get("/cluster/backup-info/not-backed-up")
        .ok()
        .map(|data| parse_uncovered(&data));

    let since = now.saturating_sub(FAILURE_WINDOW_SECS);
    let mut failures_read = false;
    let mut failures = Vec::new();
    for node in online {
        let path =
            format!("/nodes/{node}/tasks?typefilter=vzdump&errors=1&since={since}&limit={FAILURES_PER_NODE}");
        if let Ok(data) = api.get(&path) {
            failures_read = true;
            failures.extend(parse_failures(node, &data));
        }
    }
    failures.sort_by_key(|f| std::cmp::Reverse(f.at));
    failures.truncate(MAX_BACKUP_FAILURES);

    Backups {
        uncovered,
        latest: read_latest(api, online, storages),
        failures: failures_read.then_some(failures),
    }
}

/// Each guest's newest backup: from the logs of each online node's recent
/// `vzdump` runs, then from every active storage that holds backups, a
/// shared one asked once, through a node that is online. `None` when the
/// time ran out, or when no node's runs could be read and there are backup
/// storages none of which could be listed.
fn read_latest(api: &dyn Api, online: &[&str], storages: &[Storage]) -> Option<Vec<LatestBackup>> {
    let started = Instant::now();
    let mut newest = BTreeMap::new();

    let mut runs_read = false;
    for node in online {
        let Ok(data) = api.get(&format!(
            "/nodes/{node}/tasks?typefilter=vzdump&limit={RUNS_PER_NODE}"
        )) else {
            continue;
        };
        runs_read = true;
        for run in parse_runs(&data) {
            if started.elapsed() > LISTING_BUDGET {
                return None;
            }
            // `limit=0` is Proxmox's "to the end" (`PVE::Tools::dump_logfile`).
            if let Ok(log) = api.get(&format!("/nodes/{node}/tasks/{}/log?limit=0", run.upid)) {
                merge_run_log(&run, &log, &mut newest);
            }
        }
    }

    let mut asked = BTreeSet::new();
    let mut listed = 0;
    let mut wanted = 0;
    let holds_backups = storages
        .iter()
        .filter(|s| s.active && s.content.iter().any(|c| c == "backup"))
        .filter(|s| online.contains(&s.node.as_str()));
    for storage in holds_backups {
        // A shared storage is listed once, whichever node it is asked through.
        let key = if storage.shared {
            (String::new(), storage.name.clone())
        } else {
            (storage.node.clone(), storage.name.clone())
        };
        if !asked.insert(key) {
            continue;
        }
        wanted += 1;
        if started.elapsed() > LISTING_BUDGET {
            return None;
        }
        let path = format!(
            "/nodes/{}/storage/{}/content?content=backup",
            storage.node, storage.name
        );
        if let Ok(data) = api.get(&path) {
            listed += 1;
            merge_backup_content(&storage.name, &data, &mut newest);
        }
    }
    (runs_read || wanted == 0 || listed > 0).then(|| newest.into_values().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::cell::RefCell;
    use std::collections::HashMap;

    use crate::features::integrations::Failure;

    // ── Written from Proxmox's API documentation, not taken from a cluster ──

    fn resources() -> Value {
        json!([
            {"id": "storage/pve-1/local-zfs", "type": "storage", "node": "pve-1", "storage": "local-zfs",
             "plugintype": "zfspool", "shared": 0, "status": "available", "content": "images,rootdir",
             "disk": 655_000_000_000_u64, "maxdisk": 923_000_000_000_u64},
            {"id": "storage/pve-1/pbs", "type": "storage", "node": "pve-1", "storage": "pbs",
             "plugintype": "pbs", "shared": 1, "status": "available", "content": "backup",
             "disk": 1_200_000_000_000_u64, "maxdisk": 4_000_000_000_000_u64},
            {"id": "storage/pve-2/pbs", "type": "storage", "node": "pve-2", "storage": "pbs",
             "plugintype": "pbs", "shared": 1, "status": "available", "content": "backup",
             "disk": 1_200_000_000_000_u64, "maxdisk": 4_000_000_000_000_u64},
            {"id": "storage/pve-2/nfs-old", "type": "storage", "node": "pve-2", "storage": "nfs-old",
             "plugintype": "nfs", "shared": 1, "status": "unknown", "content": "backup,iso"},
            {"id": "qemu/100", "type": "qemu", "vmid": 100, "node": "pve-1", "status": "running"}
        ])
    }

    #[test]
    fn reads_each_storage_on_each_node_and_whether_it_answers() {
        let storages = parse_storages(&resources());
        assert_eq!(storages.len(), 4);
        let zfs = &storages[0];
        assert_eq!(
            (zfs.node.as_str(), zfs.name.as_str()),
            ("pve-1", "local-zfs")
        );
        assert_eq!(zfs.kind, "zfspool");
        assert_eq!(zfs.content, vec!["images", "rootdir"]);
        assert_eq!(zfs.usage.used, 655_000_000_000);
        assert!(zfs.active && !zfs.shared);
        let nfs = storages.iter().find(|s| s.name == "nfs-old").unwrap();
        assert!(!nfs.active, "status unknown: Proxmox could not reach it");
        assert_eq!(nfs.usage, Usage { used: 0, total: 0 });
    }

    #[test]
    fn reads_a_nodes_zfs_pools_and_leaves_out_a_health_it_cannot_say() {
        let data = json!([
            {"name": "rpool", "health": "DEGRADED", "size": 996_432_412_672_u64, "alloc": 665_000_000_000_u64,
             "free": 331_432_412_672_u64, "frag": 21, "dedup": 1.0},
            {"name": "tank", "health": "ONLINE", "size": 4_000_000_000_000_u64, "alloc": 10, "frag": 0},
            {"name": "odd", "health": "not a word!", "size": 1, "alloc": 1}
        ]);
        let pools = parse_zfs("pve-1", &data);
        assert_eq!(pools.len(), 2);
        assert_eq!(pools[0].health, "DEGRADED");
        assert_eq!(pools[0].frag_pct, Some(21));
        assert_eq!(pools[0].usage.total, 996_432_412_672);
    }

    #[test]
    fn reads_the_guests_no_job_covers_once_each() {
        let data = json!([
            {"vmid": 102, "name": "old-build", "type": "qemu"},
            {"vmid": "101", "name": "dns", "type": "lxc"},
            {"vmid": 102, "name": "old-build", "type": "qemu"}
        ]);
        assert_eq!(parse_uncovered(&data), vec![101, 102]);
    }

    #[test]
    fn reads_failed_backup_runs_without_proxmoxs_words_for_them() {
        let data = json!([
            {"upid": "UPID:pve-1:000A:01:6745A000:vzdump::root@pam:", "type": "vzdump", "id": "",
             "starttime": 1_764_547_200_u64, "status": "job errors", "node": "pve-1"},
            {"upid": "UPID:pve-1:000B:01:6745B000:vzdump:101:root@pam:", "type": "vzdump", "id": "101",
             "starttime": 1_764_460_800_u64, "status": "command '/mnt/backup' failed", "node": "pve-1"},
            {"type": "vzdump", "id": "100", "starttime": 1_764_400_000_u64, "status": "OK"},
            {"type": "qmstart", "id": "100", "starttime": 1_764_300_000_u64, "status": "failed"}
        ]);
        let failures = parse_failures("pve-1", &data);
        assert_eq!(
            failures,
            vec![
                BackupFailure {
                    node: "pve-1".into(),
                    at: 1_764_547_200,
                    vmid: None
                },
                BackupFailure {
                    node: "pve-1".into(),
                    at: 1_764_460_800,
                    vmid: Some(101)
                },
            ]
        );
        let json = serde_json::to_string(&failures).unwrap();
        assert!(!json.contains("/mnt/backup"), "{json}");
    }

    #[test]
    fn keeps_each_guests_newest_backup_across_storages() {
        let mut newest = BTreeMap::new();
        merge_backup_content(
            "pbs",
            &json!([
                {"volid": "pbs:backup/vm/100/2025-12-01T00:00:00Z", "vmid": 100, "ctime": 1_764_547_200_u64, "content": "backup"},
                {"volid": "pbs:backup/vm/100/2025-12-02T00:00:00Z", "vmid": 100, "ctime": 1_764_633_600_u64, "content": "backup"}
            ]),
            &mut newest,
        );
        merge_backup_content(
            "local",
            &json!([
                {"volid": "local:backup/vzdump-qemu-100.vma.zst", "vmid": 100, "ctime": 1_764_000_000_u64},
                {"volid": "local:backup/vzdump-lxc-101.tar.zst", "vmid": 101, "ctime": 1_764_100_000_u64},
                {"volid": "local:backup/no-guest.tar", "ctime": 1_764_100_000_u64}
            ]),
            &mut newest,
        );
        let latest: Vec<_> = newest.into_values().collect();
        assert_eq!(
            latest,
            vec![
                LatestBackup {
                    vmid: 100,
                    at: 1_764_633_600,
                    storage: Some("pbs".into())
                },
                LatestBackup {
                    vmid: 101,
                    at: 1_764_100_000,
                    storage: Some("local".into())
                },
            ]
        );
    }

    /// Answers by path, and remembers what it was asked.
    struct Fake {
        answers: HashMap<String, Result<Value, Failure>>,
        asked: RefCell<Vec<String>>,
    }

    impl Api for Fake {
        fn get(&self, path: &str) -> Result<Value, Failure> {
            self.asked.borrow_mut().push(path.to_string());
            self.answers
                .get(path)
                .cloned()
                .unwrap_or(Err(Failure::Status))
        }
    }

    fn fake(answers: Vec<(&str, Result<Value, Failure>)>) -> Fake {
        Fake {
            answers: answers
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect(),
            asked: RefCell::new(Vec::new()),
        }
    }

    const NOW: u64 = 1_764_633_600;

    #[test]
    fn lists_a_shared_backup_storage_once_and_skips_one_proxmox_cannot_reach() {
        let storages = parse_storages(&resources());
        let api = fake(vec![
            (
                "/cluster/backup-info/not-backed-up",
                Ok(json!([{"vmid": 102}])),
            ),
            (
                "/nodes/pve-1/storage/pbs/content?content=backup",
                Ok(json!([{"vmid": 100, "ctime": 1_764_633_600_u64}])),
            ),
        ]);
        let backups = read_backups(&api, &["pve-1", "pve-2"], &storages, NOW);
        assert_eq!(backups.uncovered, Some(vec![102]));
        assert_eq!(backups.latest.as_ref().map(Vec::len), Some(1));
        let listings: Vec<String> = api
            .asked
            .borrow()
            .iter()
            .filter(|p| p.contains("/content"))
            .cloned()
            .collect();
        assert_eq!(
            listings,
            vec!["/nodes/pve-1/storage/pbs/content?content=backup"]
        );
        // Neither node's tasks answered: not readable, not "no failures".
        assert_eq!(backups.failures, None);
    }

    #[test]
    fn asks_each_node_for_a_weeks_failed_runs() {
        let since = NOW - FAILURE_WINDOW_SECS;
        let path = format!("/nodes/pve-1/tasks?typefilter=vzdump&errors=1&since={since}&limit=64");
        let api = fake(vec![(path.as_str(), Ok(json!([])))]);
        let backups = read_backups(&api, &["pve-1"], &[], NOW);
        assert_eq!(backups.failures, Some(vec![]));
        // No storage holds backups: none to list is not "could not list".
        assert_eq!(backups.latest, Some(vec![]));
    }

    #[test]
    fn says_what_a_token_without_sys_audit_cannot_read() {
        let storages = parse_storages(&resources());
        let api = fake(vec![
            (
                "/cluster/backup-info/not-backed-up",
                Err(Failure::Forbidden),
            ),
            ("/nodes/pve-1/disks/zfs", Err(Failure::Forbidden)),
            (
                "/nodes/pve-1/storage/pbs/content?content=backup",
                Err(Failure::Forbidden),
            ),
        ]);
        let backups = read_backups(&api, &["pve-1"], &storages, NOW);
        assert_eq!(
            backups,
            Backups {
                uncovered: None,
                latest: None,
                failures: None
            }
        );
        assert_eq!(read_zfs(&api, &["pve-1"]), None);
    }

    /// A job's run that backed up 100 and 101 and failed on 102, as vzdump
    /// writes its task log (`PVE/VZDump.pm`, `debugmsg` in
    /// `PVE/VZDump/Plugin.pm`).
    fn job_log() -> Value {
        json!([
            {"n": 1, "t": "INFO: starting new backup job: vzdump --all 1 --storage pbs --mode snapshot --node pve-1"},
            {"n": 2, "t": "INFO: Starting Backup of VM 100 (qemu)"},
            {"n": 3, "t": "INFO: Finished Backup of VM 100 (00:01:23)"},
            {"n": 4, "t": "INFO: Starting Backup of VM 101 (lxc)"},
            {"n": 5, "t": "INFO: Finished Backup of VM 101 (00:00:12)"},
            {"n": 6, "t": "INFO: Starting Backup of VM 102 (qemu)"},
            {"n": 7, "t": "ERROR: Backup of VM 102 failed - no space left on device"},
            {"n": 8, "t": "INFO: Failed at 2025-12-02 01:02:03"},
            {"n": 9, "t": "TASK ERROR: job errors"}
        ])
    }

    const JOB: &str = "UPID:pve-1:0000A1B2:00C3D4E5:674D0000:vzdump::root@pam:";

    #[test]
    fn reads_finished_runs_and_leaves_out_a_upid_that_could_change_the_path() {
        let data = json!([
            {"upid": JOB, "type": "vzdump", "starttime": 1_764_633_000_u64, "endtime": 1_764_633_600_u64, "status": "job errors"},
            {"upid": "UPID:pve-1:1:2:3:vzdump:100:connlog@pve!pve-1:", "type": "vzdump", "endtime": 1_764_600_000_u64, "status": "OK"},
            {"upid": "UPID:pve-1:../../storage?x", "type": "vzdump", "endtime": 1_764_500_000_u64, "status": "OK"},
            {"upid": "UPID:pve-1:4:5:6:qmstart:100:root@pam:", "type": "qmstart", "endtime": 1_764_400_000_u64, "status": "OK"},
            {"upid": "UPID:pve-1:7:8:9:vzdump::root@pam:", "type": "vzdump", "status": "running"}
        ]);
        let runs = parse_runs(&data);
        assert_eq!(
            runs.iter().map(|r| r.end).collect::<Vec<_>>(),
            vec![1_764_633_600, 1_764_600_000]
        );
    }

    #[test]
    fn takes_each_guest_a_run_finished_and_the_storage_it_names() {
        let run = Run {
            upid: JOB.into(),
            end: 1_764_633_600,
        };
        let mut newest = BTreeMap::new();
        merge_run_log(&run, &job_log(), &mut newest);
        let latest: Vec<_> = newest.into_values().collect();
        let pbs = Some("pbs".to_string());
        assert_eq!(
            latest,
            vec![
                LatestBackup {
                    vmid: 100,
                    at: 1_764_633_600,
                    storage: pbs.clone()
                },
                LatestBackup {
                    vmid: 101,
                    at: 1_764_633_600,
                    storage: pbs
                },
            ],
            "102 failed: it is not a backup"
        );
    }

    #[test]
    fn a_run_without_storage_names_none() {
        let run = Run {
            upid: JOB.into(),
            end: 10,
        };
        let log = json!([
            {"n": 1, "t": "INFO: starting new backup job: vzdump 105 --mode stop"},
            {"n": 2, "t": "INFO: Finished Backup of VM 105 (00:00:01)"}
        ]);
        let mut newest = BTreeMap::new();
        merge_run_log(&run, &log, &mut newest);
        assert_eq!(newest[&105].storage, None);
    }

    #[test]
    fn reads_the_newest_backups_from_the_runs_when_the_listing_shows_none() {
        // What an auditor's token gets: the runs and their logs, and a
        // listing with every backup volume skipped.
        let storages = parse_storages(&resources());
        let runs = json!([
            {"upid": JOB, "type": "vzdump", "endtime": 1_764_633_600_u64, "status": "job errors"}
        ]);
        let log_path = format!("/nodes/pve-1/tasks/{JOB}/log?limit=0");
        let api = fake(vec![
            ("/nodes/pve-1/tasks?typefilter=vzdump&limit=32", Ok(runs)),
            (log_path.as_str(), Ok(job_log())),
            (
                "/nodes/pve-1/storage/pbs/content?content=backup",
                Ok(json!([])),
            ),
        ]);
        let backups = read_backups(&api, &["pve-1"], &storages, NOW);
        let latest = backups.latest.expect("read from the runs");
        assert_eq!(
            latest.iter().map(|b| (b.vmid, b.at)).collect::<Vec<_>>(),
            vec![(100, 1_764_633_600), (101, 1_764_633_600)]
        );
    }

    #[test]
    fn a_listing_with_a_newer_backup_wins_over_the_runs() {
        let mut newest = BTreeMap::new();
        merge_run_log(
            &Run {
                upid: JOB.into(),
                end: 100,
            },
            &job_log(),
            &mut newest,
        );
        merge_backup_content(
            "local",
            &json!([{"vmid": 100, "ctime": 200}, {"vmid": 101, "ctime": 50}]),
            &mut newest,
        );
        assert_eq!(
            (newest[&100].at, newest[&100].storage.as_deref()),
            (200, Some("local"))
        );
        assert_eq!(
            (newest[&101].at, newest[&101].storage.as_deref()),
            (100, Some("pbs"))
        );
    }

    #[test]
    fn writes_what_the_protocol_reads() {
        let backups = Backups {
            uncovered: Some(vec![102]),
            latest: None,
            failures: Some(vec![]),
        };
        let json = serde_json::to_value(&backups).unwrap();
        assert_eq!(json["uncovered"], json!([102]));
        assert!(json["latest"].is_null());
        let unnamed = LatestBackup {
            vmid: 105,
            at: 1_764_633_600,
            storage: None,
        };
        assert_eq!(
            serde_json::to_value(&unnamed).unwrap(),
            json!({"vmid": 105, "at": 1_764_633_600_u64, "storage": null}),
            "the shape the 1.37.0 fixture holds"
        );
        let pool = ZfsPool {
            node: "pve-1".into(),
            name: "rpool".into(),
            health: "ONLINE".into(),
            usage: Usage { used: 1, total: 2 },
            frag_pct: None,
        };
        let json = serde_json::to_value(&pool).unwrap();
        assert!(json["fragPct"].is_null());
        assert_eq!(json["usage"]["total"], 2);
    }
}
