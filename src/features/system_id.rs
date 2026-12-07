//! The host's hardware identity (roadmap O.1): what lets ConnLog tell that a
//! management controller a collector reads over Redfish is this server's.
//!
//! The firmware names the machine twice, by its SMBIOS system UUID and its
//! serial number, and the controller says the same two things about the
//! computer it manages. Both sides send keyed SHA-256 hashes of them, never
//! the values: `sha256("connlog-system-id|uuid|<uuid>")` and
//! `sha256("connlog-system-id|serial|<SERIAL>")`. The UUID goes in both byte
//! orders, because firmware and controllers disagree on the order of its
//! first three fields; the platform links a controller to a server when any
//! id is the same.
//!
//! A placeholder the firmware leaves (an all-zero UUID, "To Be Filled By
//! O.E.M.") would link unrelated machines, so it is no id at all.
//!
//! On Linux the two files are root's (`/sys/class/dmi/id/product_uuid`,
//! `product_serial`, mode 0400): `collect-system-id`, run as root by the
//! unit's `ExecStartPre=-+`, writes the hashes to the state directory, and
//! the service account reads them from there. The header is sent only on
//! the heartbeat after the platform asked (`system_ids`), which it does only
//! while its workspace reads a controller over Redfish.

use std::path::Path;

use ring::digest;

pub const SYSTEM_IDS_HEADER: &str = "X-System-Ids";
/// In the state directory, written by root, read by the service account.
const FILE: &str = "system-ids";
const PREFIX: &str = "connlog-system-id|";
/// `SYSTEM_IDS_MAX` in the protocol.
pub const MAX: usize = 3;

/// UUIDs firmware writes when nobody set one, in both byte orders.
const PLACEHOLDER_UUIDS: [&str; 2] = [
    "03000200-0400-0500-0006-000700080009",
    "00020003-0004-0005-0006-000700080009",
];

/// Serial numbers firmware writes when nobody set one, compared uppercase.
const PLACEHOLDER_SERIALS: [&str; 14] = [
    "TO BE FILLED BY O.E.M.",
    "SYSTEM SERIAL NUMBER",
    "CHASSIS SERIAL NUMBER",
    "SERIAL NUMBER",
    "DEFAULT STRING",
    "NOT SPECIFIED",
    "NOT APPLICABLE",
    "NOT AVAILABLE",
    "NONE",
    "N/A",
    "OEM",
    "0123456789",
    "123456789",
    "1234567890",
];

fn hash(kind: &str, value: &str) -> String {
    let input = format!("{PREFIX}{kind}|{value}");
    let digest = digest::digest(&digest::SHA256, input.as_bytes());
    digest.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

/// A UUID in its canonical form, lowercase with hyphens; `None` for one
/// that is malformed or a placeholder.
fn normal_uuid(raw: &str) -> Option<String> {
    let hex: String = raw
        .trim()
        .chars()
        .filter(|c| *c != '-')
        .collect::<String>()
        .to_ascii_lowercase();
    if hex.len() != 32 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    // All zero, all F, or any one digit throughout: nobody set it.
    let first = hex.chars().next()?;
    if hex.chars().all(|c| c == first) {
        return None;
    }
    let uuid = format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    );
    (!PLACEHOLDER_UUIDS.contains(&uuid.as_str())).then_some(uuid)
}

/// The same UUID with its first three fields' bytes reversed: how SMBIOS
/// before 2.6, and some controllers, write it.
fn swapped(uuid: &str) -> String {
    let fields: Vec<&str> = uuid.split('-').collect();
    let reverse = |field: &str| -> String {
        let bytes: Vec<&str> = (0..field.len())
            .step_by(2)
            .map(|i| &field[i..i + 2])
            .collect();
        bytes.into_iter().rev().collect()
    };
    format!(
        "{}-{}-{}-{}-{}",
        reverse(fields[0]),
        reverse(fields[1]),
        reverse(fields[2]),
        fields[3],
        fields[4]
    )
}

/// A serial number trimmed and uppercase; `None` for a placeholder, a
/// single character repeated, or anything not a short printable word.
fn normal_serial(raw: &str) -> Option<String> {
    let serial = raw.trim().to_ascii_uppercase();
    let first = serial.chars().next()?;
    let plausible = (3..=64).contains(&serial.len())
        && serial.chars().all(|c| c.is_ascii_graphic() || c == ' ')
        && !serial.chars().all(|c| c == first)
        && !PLACEHOLDER_SERIALS.contains(&serial.as_str());
    plausible.then_some(serial)
}

/// The ids of a machine whose firmware says this UUID and serial number:
/// the UUID in both byte orders, then the serial, each only when it is one.
pub fn ids(uuid: Option<&str>, serial: Option<&str>) -> Vec<String> {
    let mut ids = Vec::with_capacity(MAX);
    if let Some(uuid) = uuid.and_then(normal_uuid) {
        ids.push(hash("uuid", &uuid));
        let other = swapped(&uuid);
        if other != uuid {
            ids.push(hash("uuid", &other));
        }
    }
    if let Some(serial) = serial.and_then(normal_serial) {
        ids.push(hash("serial", &serial));
    }
    ids
}

/// The header's value; `None` when there is no id to send.
pub fn header_value(ids: &[String]) -> Option<String> {
    (!ids.is_empty()).then(|| ids.join(","))
}

/// A header value as the platform reads it: up to three distinct ids, each
/// SHA-256 in lowercase hex. What the fixtures check the agent against.
pub fn parse_header(raw: &str) -> Option<Vec<String>> {
    let ids: Vec<String> = raw.split(',').map(|id| id.trim().to_string()).collect();
    let valid = ids.len() <= MAX
        && ids.iter().all(|id| {
            id.len() == 64
                && id
                    .chars()
                    .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
        })
        && ids.iter().enumerate().all(|(i, id)| !ids[..i].contains(id));
    valid.then_some(ids)
}

#[cfg(target_os = "linux")]
fn read_firmware() -> Vec<String> {
    let read = |name: &str| std::fs::read_to_string(format!("/sys/class/dmi/id/{name}")).ok();
    ids(
        read("product_uuid").as_deref(),
        read("product_serial").as_deref(),
    )
}

/// FreeBSD: `kern.hostuuid`, the firmware's system UUID where it has one,
/// which any user may read. No serial number without root.
#[cfg(target_os = "freebsd")]
fn read_firmware() -> Vec<String> {
    let uuid = crate::identity::hostuuid();
    ids(uuid.as_deref(), None)
}

#[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
fn read_firmware() -> Vec<String> {
    Vec::new()
}

fn parse_file(text: &str) -> Vec<String> {
    let ids: Vec<String> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .take(MAX)
        .collect();
    parse_header(&ids.join(",")).unwrap_or_default()
}

/// This host's ids: what root saved at the service's start, else what the
/// firmware says to this process (root in a container, or FreeBSD).
pub fn local(state_dir: &Path) -> Vec<String> {
    match std::fs::read_to_string(state_dir.join(FILE)) {
        Ok(text) if !parse_file(&text).is_empty() => parse_file(&text),
        _ => read_firmware(),
    }
}

/// `connlog-agent collect-system-id` (root, from `ExecStartPre=-+`): the
/// hashes, never the values, saved where the service account reads them.
#[cfg(target_os = "linux")]
pub fn run_collect() -> anyhow::Result<()> {
    if !crate::platform::is_admin() {
        anyhow::bail!("collect-system-id runs as root, from the systemd unit");
    }
    let dir = crate::features::heartbeat_telemetry::default_state_dir();
    let ids = read_firmware();
    let body: String = ids.iter().map(|id| format!("{id}\n")).collect();
    crate::features::postmortem::write_owned_like_dir(&dir, FILE, body.as_bytes())?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn run_collect() -> anyhow::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The fixture's machine: `heartbeat-headers.json` and
    /// `integration-reports.json` carry these three hashes.
    const UUID: &str = "4C4C4544-0042-3510-8051-B4C04F4D4E32";
    const SERIAL: &str = " 7bq5nm2\n";
    const IDS: [&str; 3] = [
        "d67bd887e0dca75572ac1b7d55a34ba82b6fb8cf649d2ecec824fd948b07c34b",
        "ab7ce90289e9de92d9118278532499d0a79371b684cbcec09f94bb78f9bfb03a",
        "4fe474c59848b03a2aa71c69dd252aeae241b0b1e3d6a6acfe40ab62cd0a1650",
    ];

    #[test]
    fn hashes_the_uuid_both_ways_and_the_serial() {
        assert_eq!(ids(Some(UUID), Some(SERIAL)), IDS);
        assert_eq!(
            header_value(&ids(Some(UUID), Some(SERIAL))).as_deref(),
            Some(IDS.join(",").as_str())
        );
        // Without hyphens, as some firmware writes it.
        assert_eq!(
            ids(Some("4c4c4544004235108051b4c04f4d4e32"), None),
            IDS[..2]
        );
    }

    #[test]
    fn a_controller_writing_the_other_byte_order_still_matches() {
        let theirs = ids(Some("44454c4c-4200-1035-8051-b4c04f4d4e32"), None);
        assert!(theirs.contains(&IDS[0].to_string()));
    }

    #[test]
    fn a_placeholder_is_no_id() {
        assert!(ids(Some("00000000-0000-0000-0000-000000000000"), None).is_empty());
        assert!(ids(Some("FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF"), None).is_empty());
        assert!(ids(Some("03000200-0400-0500-0006-000700080009"), None).is_empty());
        assert!(ids(Some("00020003-0004-0005-0006-000700080009"), None).is_empty());
        assert!(ids(Some("not-a-uuid"), None).is_empty());
        for serial in [
            "To Be Filled By O.E.M.",
            "System Serial Number",
            "Default string",
            "0000000",
            "XX",
            "",
        ] {
            assert!(ids(None, Some(serial)).is_empty(), "{serial}");
        }
        assert_eq!(header_value(&[]), None);
    }

    #[test]
    fn reads_the_header_as_the_platform_does() {
        assert_eq!(parse_header(&IDS.join(",")).unwrap(), IDS);
        assert!(parse_header(&format!("{},{}", IDS[0], IDS[0])).is_none());
        assert!(parse_header(&IDS[0].to_uppercase()).is_none());
        assert!(parse_header("").is_none());
    }

    #[test]
    fn reads_what_root_saved_and_ignores_a_broken_file() {
        let dir = std::env::temp_dir().join(format!("connlog-sysid-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(FILE), format!("{}\n{}\n", IDS[0], IDS[2])).unwrap();
        assert_eq!(local(&dir), [IDS[0], IDS[2]]);
        std::fs::write(dir.join(FILE), "nonsense\n").unwrap();
        assert_eq!(parse_file("nonsense\n"), Vec::<String>::new());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
