//! Proxmox VE (apps/web/src/features/topology/README.md, T10.1): nodes, guests, bridges and
//! VLAN tags, read through its REST API with an API token whose role only
//! reads (`PVEAuditor`). Read-only: the agent only ever sends GET. From
//! 1.33.0 also what each node and guest uses, and the cluster's storage and
//! backups (`proxmox_storage`).
//!
//! Built from Proxmox's published API (`/api2/json`): `cluster/status`,
//! `cluster/resources`, each node's `network`, each guest's `config`. The
//! responses in the tests are written from that documentation, not taken
//! from a real cluster, and are labelled so.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use serde::{Serialize, Serializer};
use serde_json::Value;

use super::proxmox_storage::{self, Backups, Storage, ZfsPool};
use super::values::{cidr, flag, iface, ip, lower_mac, name_of};
use super::{https, pinning, Failure};

/// `PROXMOX_MAX_*` and `PROXMOX_NAME_MAX` in the protocol.
pub const MAX_NODES: usize = 64;
pub const MAX_BRIDGES: usize = 512;
pub const MAX_GUESTS: usize = 4000;
pub const MAX_NICS: usize = 16;
/// One read of a whole cluster stops asking for guests' configs after this:
/// the rest are reported without their interfaces, next time with them.
const READ_BUDGET: Duration = Duration::from_secs(120);

/// Bytes in use out of bytes there are.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Usage {
    pub used: u64,
    pub total: u64,
}

/// What a node or guest used at the read. A virtual machine's disk `used`
/// is 0 unless its guest agent tells Proxmox.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Resources {
    /// Thousandths of its cores in use, sent as a share from 0 to 1.
    #[serde(rename = "cpu", serialize_with = "share")]
    pub cpu_permille: u16,
    pub cores: u32,
    pub memory: Usage,
    pub disk: Usage,
    pub uptime_secs: u64,
}

/// A whole share (none, or all of its cores) as `0` or `1`, as JSON has it;
/// anything else as a fraction.
fn share<S: Serializer>(permille: &u16, serializer: S) -> Result<S::Ok, S::Error> {
    if permille.is_multiple_of(1000) {
        serializer.serialize_u16(permille / 1000)
    } else {
        serializer.serialize_f64(f64::from(*permille) / 1000.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Node {
    pub name: String,
    pub online: bool,
    pub address: Option<String>,
    /// None for a node `cluster/resources` does not list as online.
    pub resources: Option<Resources>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Bridge {
    pub node: String,
    pub name: String,
    pub ports: Vec<String>,
    pub vlan_aware: bool,
    pub cidr: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Nic {
    pub mac: String,
    pub bridge: Option<String>,
    pub vlan: Option<u16>,
    pub address: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Guest {
    pub vmid: u32,
    pub kind: &'static str,
    pub name: String,
    pub node: String,
    pub running: bool,
    pub nics: Vec<Nic>,
    pub resources: Resources,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    pub cluster: Option<String>,
    pub nodes: Vec<Node>,
    pub bridges: Vec<Bridge>,
    pub guests: Vec<Guest>,
    /// None when `cluster/resources` listed none, which a token that can
    /// see no storage gets.
    pub storages: Option<Vec<Storage>>,
    pub zfs: Option<Vec<ZfsPool>>,
    pub backups: Backups,
}

/// A GET under `/api2/json`, answered with the response's `data`.
pub trait Api {
    fn get(&self, path: &str) -> Result<Value, Failure>;
}

/// `cluster/status`: the cluster's name, and its nodes with their state
/// and address. A node on its own lists only itself.
pub fn parse_status(data: &Value) -> (Option<String>, Vec<Node>) {
    let entries = data.as_array().map(Vec::as_slice).unwrap_or_default();
    let cluster = entries
        .iter()
        .find(|e| e["type"] == "cluster")
        .and_then(|e| name_of(&e["name"]));
    let mut nodes: Vec<Node> = entries
        .iter()
        .filter(|e| e["type"] == "node")
        .filter_map(|e| {
            Some(Node {
                name: name_of(&e["name"])?,
                online: flag(&e["online"]),
                address: ip(&e["ip"]),
                resources: None,
            })
        })
        .collect();
    nodes.sort_by(|a, b| a.name.cmp(&b.name));
    nodes.truncate(MAX_NODES);
    (cluster, nodes)
}

/// A node's `network`: its bridges (Linux and Open vSwitch), with the
/// interfaces they bridge and whether they are VLAN aware.
pub fn parse_network(node: &str, data: &Value) -> Vec<Bridge> {
    let entries = data.as_array().map(Vec::as_slice).unwrap_or_default();
    entries
        .iter()
        .filter(|e| e["type"] == "bridge" || e["type"] == "OVSBridge")
        .filter_map(|e| {
            let ports = e["bridge_ports"]
                .as_str()
                .or_else(|| e["ovs_ports"].as_str())
                .unwrap_or_default()
                .split_whitespace()
                .filter_map(iface)
                .take(16)
                .collect();
            Some(Bridge {
                node: node.to_string(),
                name: iface(e["iface"].as_str()?)?,
                ports,
                vlan_aware: flag(&e["bridge_vlan_aware"]),
                cidr: cidr(&e["cidr"]),
            })
        })
        .collect()
}

/// One `netN` value of a guest's config: a VM's
/// `virtio=BC:24:11:00:00:01,bridge=vmbr0,tag=20`, a container's
/// `name=eth0,bridge=vmbr0,hwaddr=BC:24:11:00:00:02,ip=10.0.20.53/24`.
pub fn parse_nic(value: &str) -> Option<Nic> {
    let mut mac = None;
    let mut bridge = None;
    let mut vlan = None;
    let mut address = None;
    for part in value.split(',') {
        let Some((key, val)) = part.split_once('=') else {
            continue;
        };
        match key.trim() {
            "bridge" => bridge = iface(val.trim()),
            "tag" => {
                vlan = val
                    .trim()
                    .parse::<u16>()
                    .ok()
                    .filter(|v| (1..=4094).contains(v))
            }
            // A container's static address; `dhcp` and `manual` say nothing.
            "ip" => {
                address = val
                    .split('/')
                    .next()
                    .and_then(|a| a.trim().parse::<IpAddr>().ok())
                    .map(|a| a.to_string())
            }
            // A container's MAC is `hwaddr`; a VM's is the model's value
            // (`virtio=`, `e1000=`), or `macaddr` in older configs.
            _ if mac.is_none() => mac = lower_mac(val),
            _ => {}
        }
    }
    Some(Nic {
        mac: mac?,
        bridge,
        vlan,
        address,
    })
}

/// A guest's `config`: its interfaces, `net0` to `netN`, in order.
pub fn parse_config(data: &Value) -> Vec<Nic> {
    let Some(map) = data.as_object() else {
        return Vec::new();
    };
    let mut keyed: Vec<(u32, Nic)> = map
        .iter()
        .filter_map(|(key, value)| {
            let index = key.strip_prefix("net")?.parse::<u32>().ok()?;
            Some((index, parse_nic(value.as_str()?)?))
        })
        .collect();
    keyed.sort_by_key(|(index, _)| *index);
    keyed
        .into_iter()
        .map(|(_, nic)| nic)
        .take(MAX_NICS)
        .collect()
}

/// What one `cluster/resources` entry, a node's or a guest's, says it uses.
pub fn resources_of(e: &Value) -> Resources {
    let bytes = |key: &str| e[key].as_u64().unwrap_or(0);
    let cpu = e["cpu"].as_f64().unwrap_or(0.0).clamp(0.0, 1.0);
    Resources {
        // In 0..=1000 after the clamp, so the cast cannot truncate.
        cpu_permille: (cpu * 1000.0).round() as u16,
        cores: e["maxcpu"]
            .as_u64()
            .and_then(|c| u32::try_from(c).ok())
            .unwrap_or(0),
        memory: Usage {
            used: bytes("mem"),
            total: bytes("maxmem"),
        },
        disk: Usage {
            used: bytes("disk"),
            total: bytes("maxdisk"),
        },
        uptime_secs: bytes("uptime"),
    }
}

/// The online nodes' entries in `cluster/resources`, onto `nodes`.
pub fn merge_node_resources(nodes: &mut [Node], data: &Value) {
    let entries = data.as_array().map(Vec::as_slice).unwrap_or_default();
    for e in entries
        .iter()
        .filter(|e| e["type"] == "node" && e["status"] == "online")
    {
        if let Some(node) = nodes.iter_mut().find(|n| e["node"] == n.name.as_str()) {
            node.resources = Some(resources_of(e));
        }
    }
}

/// `cluster/resources`: every VM and container, templates left out, with
/// what each uses.
pub fn parse_resources(data: &Value) -> Vec<Guest> {
    let entries = data.as_array().map(Vec::as_slice).unwrap_or_default();
    let mut guests: Vec<Guest> = entries
        .iter()
        .filter(|e| !flag(&e["template"]))
        .filter_map(|e| {
            let kind = match e["type"].as_str()? {
                "qemu" => "qemu",
                "lxc" => "lxc",
                _ => return None,
            };
            let vmid = u32::try_from(e["vmid"].as_u64()?)
                .ok()
                .filter(|v| *v >= 100)?;
            Some(Guest {
                vmid,
                kind,
                name: name_of(&e["name"]).unwrap_or_else(|| format!("{kind} {vmid}")),
                node: name_of(&e["node"])?,
                running: e["status"] == "running",
                nics: Vec::new(),
                resources: resources_of(e),
            })
        })
        .collect();
    guests.sort_by_key(|g| g.vmid);
    guests.truncate(MAX_GUESTS);
    guests
}

/// The whole cluster, read once. The status and the resources must read;
/// a node's network, a guest's config, the storages, the ZFS pools and the
/// backups that do not are left out, each on its own. `now` in Unix seconds.
pub fn read(api: &dyn Api, now: u64) -> Result<Report, Failure> {
    let (cluster, mut nodes) = parse_status(&api.get("/cluster/status")?);
    // One answer for the guests, what the nodes and guests use, and the
    // storages: every type `cluster/resources` lists.
    let resources = api.get("/cluster/resources")?;
    merge_node_resources(&mut nodes, &resources);
    let online: Vec<&str> = nodes
        .iter()
        .filter(|n| n.online)
        .map(|n| n.name.as_str())
        .collect();

    let mut bridges = Vec::new();
    for node in &online {
        if let Ok(data) = api.get(&format!("/nodes/{node}/network")) {
            bridges.extend(parse_network(node, &data));
        }
    }
    bridges.truncate(MAX_BRIDGES);

    let storages = proxmox_storage::parse_storages(&resources);
    let zfs = proxmox_storage::read_zfs(api, &online);
    let backups = proxmox_storage::read_backups(api, &online, &storages, now);

    // Last, with a budget of its own: what runs out of time here is only
    // interfaces, which the next read fills in.
    let started = Instant::now();
    let mut guests = parse_resources(&resources);
    for guest in &mut guests {
        if started.elapsed() > READ_BUDGET {
            break;
        }
        if !online.contains(&guest.node.as_str()) {
            continue;
        }
        let path = format!("/nodes/{}/{}/{}/config", guest.node, guest.kind, guest.vmid);
        if let Ok(data) = api.get(&path) {
            guest.nics = parse_config(&data);
        }
    }
    Ok(Report {
        cluster,
        nodes,
        bridges,
        guests,
        storages: (!storages.is_empty()).then_some(storages),
        zfs,
        backups,
    })
}

/// The API over HTTPS, with the token in its header.
pub struct HttpApi {
    base: String,
    auth: https::Auth,
    https: https::Client,
}

impl HttpApi {
    pub fn new(
        url: &str,
        token_id: &str,
        token_secret: &str,
        fingerprint: Option<pinning::Fingerprint>,
    ) -> Result<Self, Failure> {
        Ok(Self {
            base: format!("{}/api2/json", url.trim_end_matches('/')),
            auth: https::Auth::Header(format!("PVEAPIToken={token_id}={token_secret}")),
            https: https::Client::new("proxmox", fingerprint)?,
        })
    }
}

impl Api for HttpApi {
    fn get(&self, path: &str) -> Result<Value, Failure> {
        let body = self
            .https
            .get(&format!("{}{path}", self.base), &self.auth)?;
        Ok(body["data"].clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::features::integrations::proxmox_storage::{BackupFailure, LatestBackup};
    use serde_json::json;
    use std::collections::HashMap;

    // ── Written from Proxmox's API documentation, not taken from a cluster ──

    fn status() -> Value {
        json!([
            {"type": "cluster", "name": "lab", "nodes": 2, "quorate": 1, "version": 4},
            {"type": "node", "name": "pve-2", "id": "node/pve-2", "nodeid": 2, "online": 0, "ip": "10.0.20.3", "local": 0},
            {"type": "node", "name": "pve-1", "id": "node/pve-1", "nodeid": 1, "online": 1, "ip": "10.0.20.2", "local": 1}
        ])
    }

    fn network() -> Value {
        json!([
            {"iface": "enp3s0", "type": "eth", "active": 1},
            {"iface": "vmbr0", "type": "bridge", "bridge_ports": "enp3s0", "bridge_vlan_aware": 1, "cidr": "10.0.20.2/24", "address": "10.0.20.2", "active": 1},
            {"iface": "vmbr1", "type": "OVSBridge", "ovs_ports": "bond0 vlan30", "active": 1},
            {"iface": "vmbr0.20", "type": "vlan", "active": 1}
        ])
    }

    const NOW: u64 = 1_764_633_600;
    const GIB: u64 = 1024 * 1024 * 1024;
    const MIB: u64 = 1024 * 1024;

    fn resources() -> Value {
        json!([
            {"id": "node/pve-1", "type": "node", "node": "pve-1", "status": "online", "cpu": 0.1204,
             "maxcpu": 16, "mem": 51_539_607_552_u64, "maxmem": 68_719_476_736_u64, "uptime": 2_797_200},
            {"id": "node/pve-2", "type": "node", "node": "pve-2", "status": "offline"},
            {"id": "storage/pve-1/local", "type": "storage", "node": "pve-1", "storage": "local",
             "plugintype": "dir", "shared": 0, "status": "available", "content": "iso,vztmpl,backup",
             "disk": 9_663_676_416_u64, "maxdisk": 100_931_731_456_u64},
            {"id": "qemu/100", "type": "qemu", "vmid": 100, "name": "web-1", "node": "pve-1", "status": "running",
             "maxmem": 8_589_934_592_u64},
            {"id": "lxc/101", "type": "lxc", "vmid": 101, "name": "dns", "node": "pve-1", "status": "running"},
            {"id": "qemu/102", "type": "qemu", "vmid": 102, "name": "old-build", "node": "pve-2", "status": "stopped"},
            {"id": "qemu/9000", "type": "qemu", "vmid": 9000, "name": "debian-template", "node": "pve-1", "status": "stopped", "template": 1}
        ])
    }

    struct Fake(HashMap<String, Result<Value, Failure>>);

    impl Api for Fake {
        fn get(&self, path: &str) -> Result<Value, Failure> {
            self.0.get(path).cloned().unwrap_or(Err(Failure::Status))
        }
    }

    #[test]
    fn reads_the_cluster_its_nodes_by_name_and_their_state() {
        let (cluster, nodes) = parse_status(&status());
        assert_eq!(cluster.as_deref(), Some("lab"));
        assert_eq!(
            nodes,
            vec![
                Node {
                    name: "pve-1".into(),
                    online: true,
                    address: Some("10.0.20.2".into()),
                    resources: None,
                },
                Node {
                    name: "pve-2".into(),
                    online: false,
                    address: Some("10.0.20.3".into()),
                    resources: None,
                },
            ]
        );
        // A node on its own: no cluster entry.
        let (cluster, nodes) = parse_status(&json!([{"type": "node", "name": "pve", "online": 1}]));
        assert_eq!((cluster, nodes.len()), (None, 1));
    }

    #[test]
    fn reads_linux_and_open_vswitch_bridges_and_nothing_else() {
        let bridges = parse_network("pve-1", &network());
        assert_eq!(
            bridges,
            vec![
                Bridge {
                    node: "pve-1".into(),
                    name: "vmbr0".into(),
                    ports: vec!["enp3s0".into()],
                    vlan_aware: true,
                    cidr: Some("10.0.20.2/24".into())
                },
                Bridge {
                    node: "pve-1".into(),
                    name: "vmbr1".into(),
                    ports: vec!["bond0".into(), "vlan30".into()],
                    vlan_aware: false,
                    cidr: None
                },
            ]
        );
    }

    #[test]
    fn reads_a_vm_and_a_container_interface() {
        assert_eq!(
            parse_nic("virtio=BC:24:11:00:00:01,bridge=vmbr0,firewall=1,tag=20"),
            Some(Nic {
                mac: "bc:24:11:00:00:01".into(),
                bridge: Some("vmbr0".into()),
                vlan: Some(20),
                address: None
            })
        );
        assert_eq!(
            parse_nic(
                "name=eth0,bridge=vmbr0,firewall=1,gw=10.0.20.1,hwaddr=BC:24:11:00:00:02,ip=10.0.20.53/24,type=veth"
            ),
            Some(Nic {
                mac: "bc:24:11:00:00:02".into(),
                bridge: Some("vmbr0".into()),
                vlan: None,
                address: Some("10.0.20.53".into())
            })
        );
        // DHCP says nothing about the address; a tag out of range is none.
        let nic =
            parse_nic("name=eth0,bridge=vmbr0,hwaddr=BC:24:11:00:00:03,ip=dhcp,tag=4095").unwrap();
        assert_eq!((nic.address, nic.vlan), (None, None));
        assert_eq!(parse_nic("bridge=vmbr0"), None);
    }

    #[test]
    fn reads_a_guests_interfaces_in_order_and_leaves_out_templates() {
        let nics = parse_config(&json!({
            "name": "web-1",
            "net1": "virtio=BC:24:11:00:00:0B,bridge=vmbr1",
            "net0": "virtio=BC:24:11:00:00:0A,bridge=vmbr0,tag=20",
            "memory": "4096"
        }));
        assert_eq!(
            nics.iter().map(|n| n.mac.as_str()).collect::<Vec<_>>(),
            ["bc:24:11:00:00:0a", "bc:24:11:00:00:0b"]
        );
        let guests = parse_resources(&resources());
        assert_eq!(
            guests.iter().map(|g| g.vmid).collect::<Vec<_>>(),
            [100, 101, 102]
        );
        assert_eq!((guests[1].kind, guests[2].running), ("lxc", false));
    }

    #[test]
    fn reads_the_whole_cluster_asking_offline_nodes_nothing() {
        let mut answers = HashMap::new();
        answers.insert("/cluster/status".to_string(), Ok(status()));
        answers.insert("/nodes/pve-1/network".to_string(), Ok(network()));
        answers.insert("/cluster/resources".to_string(), Ok(resources()));
        answers.insert(
            "/nodes/pve-1/qemu/100/config".to_string(),
            Ok(json!({"net0": "virtio=BC:24:11:00:00:01,bridge=vmbr0,tag=20"})),
        );
        // A config that does not read: that guest goes without interfaces.
        answers.insert(
            "/nodes/pve-1/lxc/101/config".to_string(),
            Err(Failure::Forbidden),
        );
        let report = read(&Fake(answers), NOW).unwrap();
        assert_eq!(report.cluster.as_deref(), Some("lab"));
        assert_eq!(report.bridges.len(), 2);
        assert_eq!(report.guests[0].nics[0].vlan, Some(20));
        assert!(report.guests[1].nics.is_empty());
        assert!(report.guests[2].nics.is_empty(), "pve-2 is offline");
        // What the nodes and guests use comes with the same answer.
        assert_eq!(report.nodes[0].resources.map(|r| r.cpu_permille), Some(120));
        assert_eq!(report.nodes[1].resources, None, "pve-2 is offline");
        assert_eq!(report.guests[0].resources.memory.total, 8 * GIB);
        assert_eq!(report.storages.as_ref().map(Vec::len), Some(1));
        // Nothing answered for ZFS or backups: each is "not readable".
        assert_eq!(report.zfs, None);
        assert_eq!(report.backups.uncovered, None);
    }

    #[test]
    fn reads_what_a_guest_uses_and_never_more_than_all_its_cores() {
        let guests = parse_resources(&json!([
            {"type": "qemu", "vmid": 100, "name": "web-1", "node": "pve-1", "status": "running",
             "cpu": 1.7, "maxcpu": 4, "mem": 3_221_225_472_u64, "maxmem": 8_589_934_592_u64,
             "disk": 0, "maxdisk": 34_359_738_368_u64, "uptime": 86_400},
            {"type": "lxc", "vmid": 101, "name": "dns", "node": "pve-1", "status": "stopped"}
        ]));
        assert_eq!(guests[0].resources.cpu_permille, 1000);
        assert_eq!(guests[0].resources.cores, 4);
        assert_eq!(
            guests[0].resources.disk,
            Usage {
                used: 0,
                total: 32 * GIB
            }
        );
        assert_eq!(guests[1].resources, Resources::default());
    }

    #[test]
    fn says_why_when_the_cluster_does_not_read() {
        let mut answers = HashMap::new();
        answers.insert("/cluster/status".to_string(), Err(Failure::Auth));
        assert_eq!(read(&Fake(answers), NOW), Err(Failure::Auth));
    }

    #[test]
    fn writes_the_report_as_the_protocol_reads_it() {
        let report = Report {
            cluster: None,
            nodes: vec![],
            bridges: vec![Bridge {
                node: "pve".into(),
                name: "vmbr0".into(),
                ports: vec![],
                vlan_aware: true,
                cidr: None,
            }],
            guests: vec![],
            storages: None,
            zfs: None,
            backups: Backups::default(),
        };
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["bridges"][0]["vlanAware"], true);
        assert!(json["storages"].is_null());
        assert!(json["backups"]["latest"].is_null());
    }

    fn resources_of_fixture(
        cpu_permille: u16,
        cores: u32,
        memory: (u64, u64),
        disk: (u64, u64),
        uptime_secs: u64,
    ) -> Resources {
        Resources {
            cpu_permille,
            cores,
            memory: Usage {
                used: memory.0,
                total: memory.1,
            },
            disk: Usage {
                used: disk.0,
                total: disk.1,
            },
            uptime_secs,
        }
    }

    #[test]
    fn writes_the_report_the_shared_fixture_holds() {
        let fixtures: Value =
            serde_json::from_str(protocol_fixture!("integration-reports.json")).unwrap();
        let expected = fixtures["valid"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| {
                f["description"]
                    .as_str()
                    .is_some_and(|d| d.starts_with("A cluster read by an agent from 1.33.0"))
            })
            .map(|f| f["upload"]["integrations"][0]["proxmox"].clone())
            .unwrap();
        let nic = |mac: &str, vlan, address: Option<&str>| Nic {
            mac: mac.into(),
            bridge: Some("vmbr0".into()),
            vlan,
            address: address.map(Into::into),
        };
        let guest = |vmid, kind, name: &str, node: &str, running, nics, resources| Guest {
            vmid,
            kind,
            name: name.into(),
            node: node.into(),
            running,
            nics,
            resources,
        };
        let storage = |name: &str, kind: &str, shared, content: &[&str], used, total| Storage {
            node: "pve-1".into(),
            name: name.into(),
            kind: kind.into(),
            shared,
            active: true,
            content: content.iter().map(|c| c.to_string()).collect(),
            usage: Usage { used, total },
        };
        let report = Report {
            cluster: Some("lab".into()),
            nodes: vec![
                Node {
                    name: "pve-1".into(),
                    online: true,
                    address: Some("10.0.20.2".into()),
                    resources: Some(resources_of_fixture(
                        120,
                        16,
                        (48 * GIB, 64 * GIB),
                        (9 * GIB, 94 * GIB),
                        2_797_200,
                    )),
                },
                Node {
                    name: "pve-2".into(),
                    online: false,
                    address: Some("10.0.20.3".into()),
                    resources: None,
                },
            ],
            bridges: vec![Bridge {
                node: "pve-1".into(),
                name: "vmbr0".into(),
                ports: vec!["enp3s0".into()],
                vlan_aware: true,
                cidr: Some("10.0.20.2/24".into()),
            }],
            guests: vec![
                guest(
                    100,
                    "qemu",
                    "web-1",
                    "pve-1",
                    true,
                    vec![nic("bc:24:11:00:00:01", Some(20), None)],
                    resources_of_fixture(50, 4, (3 * GIB, 8 * GIB), (0, 32 * GIB), 86_400),
                ),
                guest(
                    101,
                    "lxc",
                    "dns",
                    "pve-1",
                    true,
                    vec![nic("bc:24:11:00:00:02", None, Some("10.0.20.53"))],
                    resources_of_fixture(
                        10,
                        1,
                        (256 * MIB, 512 * MIB),
                        (2 * GIB, 8 * GIB),
                        604_800,
                    ),
                ),
                guest(
                    102,
                    "qemu",
                    "old-build",
                    "pve-2",
                    false,
                    vec![],
                    resources_of_fixture(0, 2, (0, 4 * GIB), (0, 64 * GIB), 0),
                ),
            ],
            storages: Some(vec![
                storage(
                    "local-zfs",
                    "zfspool",
                    false,
                    &["images", "rootdir"],
                    610 * GIB,
                    860 * GIB,
                ),
                storage("pbs", "pbs", true, &["backup"], 1200 * GIB, 4000 * GIB),
            ]),
            zfs: Some(vec![ZfsPool {
                node: "pve-1".into(),
                name: "rpool".into(),
                health: "DEGRADED".into(),
                usage: Usage {
                    used: 620 * GIB,
                    total: 928 * GIB,
                },
                frag_pct: Some(21),
            }]),
            backups: Backups {
                uncovered: Some(vec![102]),
                latest: Some(vec![
                    LatestBackup {
                        vmid: 100,
                        at: 1_764_633_600,
                        storage: Some("pbs".into()),
                    },
                    LatestBackup {
                        vmid: 101,
                        at: 1_764_633_900,
                        storage: Some("pbs".into()),
                    },
                ]),
                failures: Some(vec![
                    BackupFailure {
                        node: "pve-1".into(),
                        at: 1_764_547_200,
                        vmid: None,
                    },
                    BackupFailure {
                        node: "pve-1".into(),
                        at: 1_764_460_800,
                        vmid: Some(101),
                    },
                ]),
            },
        };
        assert_eq!(serde_json::to_value(&report).unwrap(), expected);
    }
}
