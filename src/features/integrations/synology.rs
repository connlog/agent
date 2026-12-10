//! A Synology NAS over SNMP (roadmap W.16): its system, power and fan
//! status, temperature, model and DSM version, each drive's health, each
//! volume's state and size, and the UPS it is on. Each part goes as a
//! hardware component in a management controller's shape
//! (`redfish::Component`), so the platform raises and clears hardware
//! incidents for a NAS exactly as it does for a server's BMC.
//!
//! Built from Synology's published MIB (Synology DiskStation MIB Guide,
//! enterprise 1.3.6.1.4.1.6574): SYNOLOGY-SYSTEM-MIB, -DISK-MIB, -RAID-MIB
//! and -UPS-MIB, plus sysName and the NAS's own addresses from MIB-II. The
//! tables in the tests are written from that guide, not walked off a NAS,
//! and are labelled so. Read-only: GET and GETNEXT/GETBULK, nothing else.

use serde::Serialize;
use serde_json::{Map, Value as Json};

use super::redfish::Component;
use super::snmp::ber::Value;
use super::switch::{by_index, text, Mib};
use super::Failure;
use crate::features::bmc::Health;

/// `REDFISH_MAX_COMPONENTS` in the protocol: a NAS with expansion units
/// holds a few hundred drives at most.
pub const MAX_COMPONENTS: usize = 256;
/// `SYNOLOGY_MAX_ADDRESSES` in the protocol.
pub const MAX_ADDRESSES: usize = 16;

const SYS_NAME: [u32; 9] = [1, 3, 6, 1, 2, 1, 1, 5, 0];
/// ipAdEntIfIndex: the NAS's own IPv4 addresses, as the row index a.b.c.d.
const IP_AD_ENT_IF_INDEX: [u32; 10] = [1, 3, 6, 1, 2, 1, 4, 20, 1, 2];

const SYNOLOGY: [u32; 7] = [1, 3, 6, 1, 4, 1, 6574];

/// A scalar under the Synology tree: `SYNOLOGY ++ arcs ++ [0]`.
fn scalar(arcs: &[u32]) -> Vec<u32> {
    [&SYNOLOGY[..], arcs, &[0]].concat()
}

/// A column of a Synology table: `SYNOLOGY ++ table ++ [column]`.
fn column(table: &[u32], column: u32) -> Vec<u32> {
    [&SYNOLOGY[..], table, &[column]].concat()
}

// SYNOLOGY-SYSTEM-MIB (.1): Normal (1), Failed (2), except where said.
const SYSTEM_STATUS: [u32; 2] = [1, 1];
const TEMPERATURE: [u32; 2] = [1, 2];
const POWER_STATUS: [u32; 2] = [1, 3];
const SYSTEM_FAN_STATUS: [u32; 3] = [1, 4, 1];
const CPU_FAN_STATUS: [u32; 3] = [1, 4, 2];
const MODEL_NAME: [u32; 3] = [1, 5, 1];
const SERIAL_NUMBER: [u32; 3] = [1, 5, 2];
const VERSION: [u32; 3] = [1, 5, 3];
/// Available (1), Unavailable (2), Connecting (3), Disconnected (4), Others (5).
const UPGRADE_AVAILABLE: [u32; 3] = [1, 5, 4];
/// DSM 7.1 and later.
const THERMAL_STATUS: [u32; 2] = [1, 8];

// SYNOLOGY-DISK-MIB (.2): diskTable's entry.
const DISK: [u32; 3] = [2, 1, 1];
const DISK_ID: u32 = 2;
const DISK_MODEL: u32 = 3;
const DISK_TYPE: u32 = 4;
const DISK_STATUS: u32 = 5;
const DISK_TEMPERATURE: u32 = 6;
const DISK_ROLE: u32 = 7;
const DISK_BAD_SECTOR: u32 = 9;
const DISK_REMAIN_LIFE: u32 = 11;
const DISK_NAME: u32 = 12;
/// DSM 7.1 and later.
const DISK_HEALTH: u32 = 13;

// SYNOLOGY-RAID-MIB (.3): raidTable's entry.
const RAID: [u32; 3] = [3, 1, 1];
const RAID_NAME: u32 = 2;
const RAID_STATUS: u32 = 3;
const RAID_FREE_SIZE: u32 = 4;
const RAID_TOTAL_SIZE: u32 = 5;
const RAID_HOTSPARE_COUNT: u32 = 6;

// SYNOLOGY-UPS-MIB (.4): present only while a UPS is connected, and only
// what that UPS reports.
const UPS_MODEL: [u32; 3] = [4, 1, 1];
const UPS_STATUS: [u32; 3] = [4, 2, 1];
const UPS_LOAD: [u32; 4] = [4, 2, 12, 1];
const UPS_CHARGE: [u32; 4] = [4, 3, 1, 1];

/// Rows a table is walked to: a disk table row has 13 columns read.
const TABLE_ROWS: usize = MAX_COMPONENTS;

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    /// sysName: the name the NAS was given in DSM.
    pub name: Option<String>,
    /// The address it was read at, where the integration names one.
    pub address: Option<String>,
    /// `DS920+`, `RS1221+`.
    pub model: Option<String>,
    /// `DSM 7.2-64570 Update 3`.
    pub dsm_version: Option<String>,
    /// Whether DSM says an update is waiting; null where it cannot tell
    /// (not connected to Synology, or another answer).
    pub update_available: Option<bool>,
    /// Its own IPv4 addresses, loopback left out: what links it to the
    /// server its agent reports, when it runs one.
    pub addresses: Vec<String>,
    /// Its parts, as a management controller's are: system, power supply,
    /// fans, temperature, drives, volumes (`volume`), UPS.
    pub components: Vec<Component>,
}

/// Normal (1) or Failed (2), the system MIB's every status.
fn normal_or_failed(value: &Value) -> Option<Health> {
    match value.as_int()? {
        1 => Some(Health::Ok),
        2 => Some(Health::Critical),
        _ => Some(Health::Unknown),
    }
}

fn worst(a: Health, b: Health) -> Health {
    let rank = |h: Health| match h {
        Health::Ok => 0,
        Health::Unknown => 1,
        Health::Warning => 2,
        Health::Critical => 3,
    };
    if rank(b) > rank(a) {
        b
    } else {
        a
    }
}

fn part(kind: &'static str, key: &str, name: &str, health: Health) -> Component {
    Component {
        kind,
        key: key.to_string(),
        name: name.to_string(),
        health,
        state: None,
        failure_predicted: false,
        attributes: Map::new(),
    }
}

fn put(attributes: &mut Map<String, Json>, key: &str, value: impl Into<Json>) {
    attributes.insert(key.to_string(), value.into());
}

/// What reading a NAS does with a table DSM leaves out or a view hides: it
/// is a table the NAS does not have. Anything else ends the read.
fn optional<T: Default>(read: Result<T, Failure>) -> Result<T, Failure> {
    match read {
        Err(Failure::Forbidden | Failure::Status) => Ok(T::default()),
        other => other,
    }
}

/// The NAS, read once. sysName must answer (that is where a wrong community
/// or user shows) and so must the model: a device without Synology's MIB,
/// or a view that does not include it, is `invalid`. `names`: whether the
/// workspace takes device names, which the NAS's serial number is treated as.
pub fn read(mib: &mut dyn Mib, names: bool) -> Result<Report, Failure> {
    let name = text(&mib.get(&SYS_NAME)?);
    let model = text(&mib.get(&scalar(&MODEL_NAME))?).ok_or(Failure::Invalid)?;
    let mut get = |arcs: &[u32]| match mib.get(&scalar(arcs)) {
        Err(Failure::Forbidden | Failure::Status) => Ok(Value::Missing),
        other => other,
    };

    let dsm_version = text(&get(&VERSION)?);
    let update_available = match get(&UPGRADE_AVAILABLE)?.as_int() {
        Some(1) => Some(true),
        Some(2) => Some(false),
        _ => None,
    };
    let system_status = normal_or_failed(&get(&SYSTEM_STATUS)?);
    let power = normal_or_failed(&get(&POWER_STATUS)?);
    let system_fan = normal_or_failed(&get(&SYSTEM_FAN_STATUS)?);
    let cpu_fan = normal_or_failed(&get(&CPU_FAN_STATUS)?);
    let thermal = normal_or_failed(&get(&THERMAL_STATUS)?);
    let temperature = get(&TEMPERATURE)?
        .as_int()
        .filter(|t| (-40..=150).contains(t));
    let serial = if names {
        text(&get(&SERIAL_NUMBER)?)
    } else {
        None
    };
    let ups_model = text(&get(&UPS_MODEL)?);
    let ups_status = text(&get(&UPS_STATUS)?);
    let ups_load = get(&UPS_LOAD)?.as_float();
    let ups_charge = get(&UPS_CHARGE)?.as_float();

    let mut components = Vec::new();
    let mut system = part(
        "system",
        "system",
        &model,
        system_status.unwrap_or(Health::Unknown),
    );
    put(&mut system.attributes, "source", "synology");
    put(&mut system.attributes, "manufacturer", "Synology");
    put(&mut system.attributes, "model", model.clone());
    if let Some(version) = &dsm_version {
        put(&mut system.attributes, "firmware_version", version.clone());
    }
    if let Some(serial) = serial {
        put(&mut system.attributes, "serial_number", serial);
    }
    components.push(system);
    if let Some(health) = power {
        components.push(part("psu", "power", "Power", health));
    }
    for (key, name, health) in [
        ("system-fan", "System fan", system_fan),
        ("cpu-fan", "CPU fan", cpu_fan),
    ] {
        if let Some(health) = health {
            components.push(part("fan", key, name, health));
        }
    }
    if temperature.is_some() || thermal.is_some() {
        // Without DSM 7.1's thermal status, only the reading is known.
        let mut sensor = part(
            "temperature",
            "system",
            "System",
            thermal.unwrap_or(Health::Unknown),
        );
        if let Some(celsius) = temperature {
            put(&mut sensor.attributes, "reading_celsius", celsius);
        }
        components.push(sensor);
    }
    components.extend(optional(read_drives(mib))?);
    components.extend(optional(read_raid_groups(mib))?);
    if ups_model.is_some() || ups_status.is_some() {
        components.push(ups(ups_model, ups_status, ups_load, ups_charge));
    }
    components.truncate(MAX_COMPONENTS);

    Ok(Report {
        name,
        address: None,
        model: Some(model),
        dsm_version,
        update_available,
        addresses: optional(read_addresses(mib))?,
        components,
    })
}

/// diskStatus (1 to 6) and DSM 7.1's diskHealthStatus (1 to 4), the worse
/// of the two; and whether the drive is failing, which DSM says only in
/// the second.
fn drive_health(status: Option<i64>, health: Option<i64>) -> (Health, bool) {
    let by_status = match status {
        // Normal, Initialized, Not initialized: a drive outside any group is not failing.
        Some(1..=3) => Health::Ok,
        // System partition failed: DSM repairs it from the other drives.
        Some(4) => Health::Warning,
        // Crashed, Disconnect.
        Some(5 | 6) => Health::Critical,
        _ => Health::Unknown,
    };
    let (by_health, failing) = match health {
        Some(1) => (Health::Ok, false),
        Some(2) => (Health::Warning, false),
        Some(3) => (Health::Critical, false),
        Some(4) => (Health::Critical, true),
        _ => (Health::Unknown, false),
    };
    // An older DSM has no health column: its status alone decides.
    let health = if health.is_none() {
        by_status
    } else {
        worst(by_status, by_health)
    };
    (health, failing)
}

fn read_drives(mib: &mut dyn Mib) -> Result<Vec<Component>, Failure> {
    let mut col = |c: u32| -> Result<_, Failure> {
        let root = column(&DISK, c);
        Ok(by_index(&optional(mib.walk(&root, TABLE_ROWS))?, &root))
    };
    let ids = col(DISK_ID)?;
    let names = col(DISK_NAME)?;
    let models = col(DISK_MODEL)?;
    let types = col(DISK_TYPE)?;
    let statuses = col(DISK_STATUS)?;
    let temperatures = col(DISK_TEMPERATURE)?;
    let roles = col(DISK_ROLE)?;
    let bad_sectors = col(DISK_BAD_SECTOR)?;
    let life = col(DISK_REMAIN_LIFE)?;
    let health = col(DISK_HEALTH)?;

    let rows: std::collections::BTreeSet<u32> =
        statuses.keys().chain(names.keys()).copied().collect();
    Ok(rows
        .into_iter()
        .map(|i| {
            let int =
                |m: &std::collections::BTreeMap<u32, Value>| m.get(&i).and_then(Value::as_int);
            let word = |m: &std::collections::BTreeMap<u32, Value>| m.get(&i).and_then(text);
            let name = word(&names)
                .or_else(|| word(&ids))
                .unwrap_or_else(|| format!("Drive {}", i + 1));
            let (state_health, failing) = drive_health(int(&statuses), int(&health));
            let mut drive = part("drive", &format!("disk.{i}"), &name, state_health);
            drive.failure_predicted = failing;
            let role = word(&roles);
            // The console reads Redfish's word for a hot spare.
            drive.state = role.as_deref().map(|r| {
                if r == "hotspare" {
                    "StandbySpare".to_string()
                } else {
                    r.to_string()
                }
            });
            let a = &mut drive.attributes;
            if let Some(model) = word(&models) {
                put(a, "model", model);
            }
            if let Some(kind) = word(&types) {
                put(a, "media_type", kind);
            }
            if let Some(t) = int(&temperatures).filter(|t| (-40..=150).contains(t)) {
                put(a, "temperature_celsius", t);
            }
            if let Some(n) = int(&bad_sectors).filter(|n| *n >= 0) {
                put(a, "bad_sectors", n);
            }
            // -1, or anything outside 0 to 100: DSM cannot estimate it.
            if let Some(left) = int(&life).filter(|n| (0..=100).contains(n)) {
                put(a, "media_life_left_percent", left);
            }
            drive
        })
        .collect())
}

/// raidStatus (1 to 21): its word, and what it means for the data on it.
/// Degraded and crashed groups have lost their redundancy or their data;
/// a repair runs without redundancy until it ends; every other state is
/// DSM at work (a scrub, an expansion, a migration) on a group that is
/// whole.
fn raid_state(status: Option<i64>) -> (Health, &'static str) {
    match status {
        Some(1) => (Health::Ok, "Normal"),
        Some(2) => (Health::Warning, "Repairing"),
        Some(3) => (Health::Ok, "Migrating"),
        Some(4) => (Health::Ok, "Expanding"),
        Some(5) => (Health::Ok, "Deleting"),
        Some(6) => (Health::Ok, "Creating"),
        Some(7) => (Health::Ok, "Syncing"),
        Some(8) => (Health::Ok, "Checking parity"),
        Some(9) => (Health::Ok, "Assembling"),
        Some(10) => (Health::Ok, "Canceling"),
        Some(11) => (Health::Critical, "Degraded"),
        Some(12) => (Health::Critical, "Crashed"),
        Some(13) => (Health::Ok, "Scrubbing"),
        Some(14) => (Health::Ok, "Deploying"),
        Some(15) => (Health::Ok, "Undeploying"),
        Some(16) => (Health::Ok, "Mounting cache"),
        Some(17) => (Health::Ok, "Unmounting cache"),
        Some(18) => (Health::Ok, "Expanding"),
        Some(19) => (Health::Ok, "Converting"),
        Some(20) => (Health::Ok, "Migrating"),
        _ => (Health::Unknown, "Unknown"),
    }
}

fn read_raid_groups(mib: &mut dyn Mib) -> Result<Vec<Component>, Failure> {
    let mut col = |c: u32| -> Result<_, Failure> {
        let root = column(&RAID, c);
        Ok(by_index(&optional(mib.walk(&root, TABLE_ROWS))?, &root))
    };
    let names = col(RAID_NAME)?;
    let statuses = col(RAID_STATUS)?;
    let free = col(RAID_FREE_SIZE)?;
    let total = col(RAID_TOTAL_SIZE)?;
    let spares = col(RAID_HOTSPARE_COUNT)?;
    let bytes = |m: &std::collections::BTreeMap<u32, Value>, i: &u32| match m.get(i) {
        Some(Value::Unsigned(n)) => Some(*n),
        Some(v) => v.as_int().and_then(|n| u64::try_from(n).ok()),
        None => None,
    };
    Ok(names
        .iter()
        .filter_map(|(i, v)| Some((*i, text(v)?)))
        .map(|(i, name)| {
            let (health, word) = raid_state(statuses.get(&i).and_then(Value::as_int));
            let mut group = part("volume", &format!("raid.{i}"), &name, health);
            group.state = Some(word.to_string());
            let a = &mut group.attributes;
            if let Some(n) = bytes(&total, &i) {
                put(a, "capacity_bytes", n);
            }
            if let Some(n) = bytes(&free, &i) {
                put(a, "free_bytes", n);
            }
            if let Some(n) = spares.get(&i).and_then(Value::as_int).filter(|n| *n >= 0) {
                put(a, "hot_spares", n);
            }
            group
        })
        .collect())
}

/// The UPS DSM watches. Its status is Network UPS Tools' (DSM runs NUT):
/// words such as `OL` (on line), `OB` (on battery), `LB` (low battery),
/// `RB` (replace battery), several at once, `OL CHRG`.
fn ups(
    model: Option<String>,
    status: Option<String>,
    load: Option<f64>,
    charge: Option<f64>,
) -> Component {
    let words: Vec<&str> = status.as_deref().unwrap_or("").split_whitespace().collect();
    let has = |w: &str| words.iter().any(|x| x.eq_ignore_ascii_case(w));
    let health = if has("LB") {
        Health::Critical
    } else if has("OB") || has("RB") || has("OVER") {
        Health::Warning
    } else if has("OL") {
        Health::Ok
    } else {
        Health::Unknown
    };
    let mut component = part("ups", "ups", model.as_deref().unwrap_or("UPS"), health);
    component.state = status;
    if let Some(model) = model {
        put(&mut component.attributes, "model", model);
    }
    let percent = |n: f64| (n * 10.0).round() / 10.0;
    if let Some(n) = charge.filter(|n| (0.0..=100.0).contains(n)) {
        put(
            &mut component.attributes,
            "battery_charge_percent",
            percent(n),
        );
    }
    if let Some(n) = load.filter(|n| *n >= 0.0) {
        put(&mut component.attributes, "load_percent", percent(n));
    }
    component
}

/// The NAS's own IPv4 addresses, loopback and link-local left out.
fn read_addresses(mib: &mut dyn Mib) -> Result<Vec<String>, Failure> {
    let rows = mib.walk(&IP_AD_ENT_IF_INDEX, MAX_ADDRESSES * 2)?;
    Ok(rows
        .iter()
        .filter_map(
            |(oid, _)| match oid.strip_prefix(&IP_AD_ENT_IF_INDEX[..])? {
                [a, b, c, d] => {
                    let octet = |n: &u32| u8::try_from(*n).ok();
                    Some(std::net::Ipv4Addr::new(
                        octet(a)?,
                        octet(b)?,
                        octet(c)?,
                        octet(d)?,
                    ))
                }
                _ => None,
            },
        )
        .filter(|ip| !(ip.is_loopback() || ip.is_link_local() || ip.is_unspecified()))
        .map(|ip| ip.to_string())
        .take(MAX_ADDRESSES)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::super::snmp::tests::{mib, FakeAgent};
    use super::super::snmp::{Client, Security};
    use super::*;

    // ── Written from the Synology DiskStation MIB Guide, not walked off a NAS ──

    fn bytes(s: &str) -> Value {
        Value::Bytes(s.as_bytes().to_vec())
    }

    fn at(table: &[u32], c: u32, row: u32) -> Vec<u32> {
        [column(table, c), vec![row]].concat()
    }

    fn opaque_float(n: f32) -> Value {
        Value::Opaque([&[0x9f, 0x78, 4][..], &n.to_be_bytes()].concat())
    }

    /// A DS920+ on DSM 7.2: two drives in one SHR group, the second
    /// failing, the group degraded, a UPS on battery.
    pub(crate) fn ds920() -> Vec<(Vec<u32>, Value)> {
        vec![
            (SYS_NAME.to_vec(), bytes("nas-1")),
            (scalar(&SYSTEM_STATUS), Value::Integer(1)),
            (scalar(&TEMPERATURE), Value::Integer(41)),
            (scalar(&POWER_STATUS), Value::Integer(1)),
            (scalar(&SYSTEM_FAN_STATUS), Value::Integer(1)),
            (scalar(&CPU_FAN_STATUS), Value::Integer(1)),
            (scalar(&MODEL_NAME), bytes("DS920+")),
            (scalar(&SERIAL_NUMBER), bytes("2040QXR123456")),
            (scalar(&VERSION), bytes("DSM 7.2-64570 Update 3")),
            (scalar(&UPGRADE_AVAILABLE), Value::Integer(1)),
            (scalar(&THERMAL_STATUS), Value::Integer(1)),
            (at(&DISK, DISK_ID, 0), bytes("sata1")),
            (at(&DISK, DISK_ID, 1), bytes("sata2")),
            (at(&DISK, DISK_MODEL, 0), bytes("WD40EFPX-68C6CN0")),
            (at(&DISK, DISK_MODEL, 1), bytes("WD40EFPX-68C6CN0")),
            (at(&DISK, DISK_TYPE, 0), bytes("SATA")),
            (at(&DISK, DISK_TYPE, 1), bytes("SATA")),
            (at(&DISK, DISK_STATUS, 0), Value::Integer(1)),
            (at(&DISK, DISK_STATUS, 1), Value::Integer(1)),
            (at(&DISK, DISK_TEMPERATURE, 0), Value::Integer(36)),
            (at(&DISK, DISK_TEMPERATURE, 1), Value::Integer(38)),
            (at(&DISK, DISK_ROLE, 0), bytes("data")),
            (at(&DISK, DISK_ROLE, 1), bytes("data")),
            (at(&DISK, DISK_BAD_SECTOR, 0), Value::Integer(0)),
            (at(&DISK, DISK_BAD_SECTOR, 1), Value::Integer(112)),
            (at(&DISK, DISK_REMAIN_LIFE, 0), Value::Integer(-1)),
            (at(&DISK, DISK_REMAIN_LIFE, 1), Value::Integer(-1)),
            (at(&DISK, DISK_NAME, 0), bytes("Drive 1")),
            (at(&DISK, DISK_NAME, 1), bytes("Drive 2")),
            (at(&DISK, DISK_HEALTH, 0), Value::Integer(1)),
            (at(&DISK, DISK_HEALTH, 1), Value::Integer(4)),
            (at(&RAID, RAID_NAME, 0), bytes("Storage Pool 1")),
            (at(&RAID, RAID_STATUS, 0), Value::Integer(11)),
            (
                at(&RAID, RAID_FREE_SIZE, 0),
                Value::Unsigned(1_200_000_000_000),
            ),
            (
                at(&RAID, RAID_TOTAL_SIZE, 0),
                Value::Unsigned(3_840_000_000_000),
            ),
            (at(&RAID, RAID_HOTSPARE_COUNT, 0), Value::Integer(0)),
            (scalar(&UPS_MODEL), bytes("Back-UPS ES 700G")),
            (scalar(&UPS_STATUS), bytes("OB DISCHRG")),
            (scalar(&UPS_LOAD), opaque_float(18.0)),
            (scalar(&UPS_CHARGE), opaque_float(87.5)),
            (
                [&IP_AD_ENT_IF_INDEX[..], &[10, 0, 20, 5]].concat(),
                Value::Integer(2),
            ),
            (
                [&IP_AD_ENT_IF_INDEX[..], &[127, 0, 0, 1]].concat(),
                Value::Integer(1),
            ),
        ]
    }

    pub(crate) fn read_nas(rows: Vec<(Vec<u32>, Value)>, names: bool) -> Result<Report, Failure> {
        let entries: Vec<(&[u32], Value)> = rows
            .iter()
            .map(|(o, v)| (o.as_slice(), v.clone()))
            .collect();
        let agent = FakeAgent::v2c(mib(&entries), "public");
        let mut client = Client::new(
            agent,
            &Security::V2c {
                community: "public".into(),
            },
        );
        read(&mut client, names)
    }

    fn find<'a>(report: &'a Report, kind: &str, key: &str) -> &'a Component {
        report
            .components
            .iter()
            .find(|c| c.kind == kind && c.key == key)
            .unwrap_or_else(|| panic!("no {kind} {key}"))
    }

    #[test]
    fn reads_the_system_its_parts_and_its_addresses() {
        let report = read_nas(ds920(), false).unwrap();
        assert_eq!(report.name.as_deref(), Some("nas-1"));
        assert_eq!(report.model.as_deref(), Some("DS920+"));
        assert_eq!(
            report.dsm_version.as_deref(),
            Some("DSM 7.2-64570 Update 3")
        );
        assert_eq!(report.update_available, Some(true));
        assert_eq!(report.addresses, ["10.0.20.5"]);
        let system = find(&report, "system", "system");
        assert_eq!(system.health, Health::Ok);
        assert_eq!(system.attributes["source"], "synology");
        assert_eq!(find(&report, "psu", "power").health, Health::Ok);
        assert_eq!(find(&report, "fan", "cpu-fan").health, Health::Ok);
        let sensor = find(&report, "temperature", "system");
        assert_eq!(sensor.attributes["reading_celsius"], 41);
    }

    #[test]
    fn a_failing_drive_and_a_degraded_group_are_critical() {
        let report = read_nas(ds920(), false).unwrap();
        let healthy = find(&report, "drive", "disk.0");
        assert_eq!(
            (healthy.name.as_str(), healthy.health),
            ("Drive 1", Health::Ok)
        );
        assert!(!healthy.attributes.contains_key("media_life_left_percent"));
        let failing = find(&report, "drive", "disk.1");
        assert_eq!(failing.health, Health::Critical);
        assert!(failing.failure_predicted);
        assert_eq!(failing.attributes["bad_sectors"], 112);
        let group = find(&report, "volume", "raid.0");
        assert_eq!(group.name, "Storage Pool 1");
        assert_eq!(group.health, Health::Critical);
        assert_eq!(group.state.as_deref(), Some("Degraded"));
        assert_eq!(group.attributes["capacity_bytes"], 3_840_000_000_000_u64);
        assert_eq!(group.attributes["free_bytes"], 1_200_000_000_000_u64);
    }

    #[test]
    fn a_ups_on_battery_is_a_warning_and_low_battery_critical() {
        let report = read_nas(ds920(), false).unwrap();
        let ups = find(&report, "ups", "ups");
        assert_eq!(ups.health, Health::Warning);
        assert_eq!(ups.state.as_deref(), Some("OB DISCHRG"));
        assert_eq!(ups.attributes["battery_charge_percent"], 87.5);
        assert_eq!(ups.attributes["load_percent"], 18.0);
        let low = super::ups(None, Some("OB LB".into()), None, None);
        assert_eq!((low.name.as_str(), low.health), ("UPS", Health::Critical));
        let online = super::ups(None, Some("OL CHRG".into()), None, None);
        assert_eq!(online.health, Health::Ok);
    }

    #[test]
    fn the_serial_number_only_with_device_names() {
        let without = read_nas(ds920(), false).unwrap();
        assert!(!find(&without, "system", "system")
            .attributes
            .contains_key("serial_number"));
        let with = read_nas(ds920(), true).unwrap();
        assert_eq!(
            find(&with, "system", "system").attributes["serial_number"],
            "2040QXR123456"
        );
    }

    #[test]
    fn an_older_dsm_without_health_columns_reads_by_status() {
        let rows: Vec<_> = ds920()
            .into_iter()
            .filter(|(oid, _)| {
                !oid.starts_with(&column(&DISK, DISK_HEALTH)) && *oid != scalar(&THERMAL_STATUS)
            })
            .collect();
        let report = read_nas(rows, false).unwrap();
        let drive = find(&report, "drive", "disk.1");
        assert_eq!(drive.health, Health::Ok);
        assert!(!drive.failure_predicted);
        assert_eq!(
            find(&report, "temperature", "system").health,
            Health::Unknown
        );
        assert_eq!(drive_health(Some(5), None), (Health::Critical, false));
        assert_eq!(drive_health(Some(4), Some(1)), (Health::Warning, false));
    }

    #[test]
    fn a_hot_spare_reads_as_a_spare_and_no_ups_as_none() {
        let rows: Vec<_> = ds920()
            .into_iter()
            .filter(|(oid, _)| !oid.starts_with(&[&SYNOLOGY[..], &[4]].concat()))
            .map(|(oid, v)| {
                if oid == at(&DISK, DISK_ROLE, 0) {
                    (oid, bytes("hotspare"))
                } else {
                    (oid, v)
                }
            })
            .collect();
        let report = read_nas(rows, false).unwrap();
        assert_eq!(
            find(&report, "drive", "disk.0").state.as_deref(),
            Some("StandbySpare")
        );
        assert!(report.components.iter().all(|c| c.kind != "ups"));
    }

    #[test]
    fn a_device_without_synologys_mib_is_invalid() {
        let rows = vec![(SYS_NAME.to_vec(), bytes("sw-core"))];
        assert_eq!(read_nas(rows, false), Err(Failure::Invalid));
    }

    #[test]
    fn every_raid_state_has_a_word() {
        for status in 1..=21 {
            let (_, word) = raid_state(Some(status));
            assert!(!word.is_empty());
        }
        assert_eq!(raid_state(Some(2)).0, Health::Warning);
        assert_eq!(raid_state(Some(12)).0, Health::Critical);
        assert_eq!(raid_state(Some(13)), (Health::Ok, "Scrubbing"));
    }

    #[test]
    fn writes_the_report_the_shared_fixture_holds() {
        let fixtures: serde_json::Value =
            serde_json::from_str(protocol_fixture!("integration-reports.json")).unwrap();
        let expected = fixtures["valid"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["upload"]["integrations"][0]["kind"] == "synology")
            .map(|f| f["upload"]["integrations"][0]["synology"].clone())
            .expect("a fixture with a Synology NAS");
        let mut report = read_nas(ds920(), false).unwrap();
        report.address = Some("10.0.20.5".into());
        assert_eq!(serde_json::to_value(report).unwrap(), expected);
    }
}
