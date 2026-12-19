//! The agent's half of the security report: what any user on the host may
//! read. Nothing here needs a privilege the service account lacks.
//!
//! * **Listeners** (E.1): the TCP sockets in LISTEN and the bound UDP
//!   sockets of `/proc/net/{tcp,tcp6,udp,udp6}` whose address is every
//!   address (`0.0.0.0`, `::`) or a public one. Loopback and private
//!   addresses are left out: a service there is not open to the internet.
//!   Never the program behind a port: the kernel's tables do not name it to
//!   another user, and the report would not send it if they did.
//! * **Updates** (E.1): each security update `apt-get -s dist-upgrade` would
//!   install, the binary package, the version installed and the one it moves
//!   to, with the source package and its installed version from
//!   `dpkg-query`, which is what security data is filed under. Asked again
//!   only when apt's database or lists change, or every six hours, like the
//!   update counts.
//! * **Kernel**: the running release and the newest one in `/boot`.
//! * **Reboot required**: `/var/run/reboot-required`.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime};

use serde::{Deserialize, Serialize};

use crate::features::network_inventory::{parse_proc_ip, parse_tcp_listeners};
use crate::features::reachability::is_private;
use crate::features::series::upkeep;

/// More than this many listeners, or updates, are left out (sorted first,
/// so the same host always sends the same ones).
pub const MAX_LISTENERS: usize = 256;
pub const MAX_UPDATES: usize = 512;
const REFRESH: Duration = Duration::from_secs(6 * 60 * 60);
const DPKG_QUERY: &str = "/usr/bin/dpkg-query";
const DPKG_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_DPKG_BYTES: u64 = 512 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    /// Bound to every address: open wherever the host's addresses reach.
    Wildcard,
    /// Bound to one public address.
    Public,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Listener {
    pub proto: Proto,
    pub port: u16,
    pub scope: Scope,
}

/// An address's scope, or none when it is not reachable from outside.
fn scope_of(ip: &IpAddr) -> Option<Scope> {
    if ip.is_unspecified() {
        return Some(Scope::Wildcard);
    }
    if ip.is_loopback() || ip.is_multicast() || is_private(ip) {
        return None;
    }
    Some(Scope::Public)
}

/// The bound UDP sockets of a `/proc/net/udp` or `udp6` file: state `07`
/// (unconnected) with a remote of all zeros, which is what a UDP server is.
pub fn parse_udp_bound(text: &str) -> Vec<(IpAddr, u16)> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let _slot = fields.next()?;
            let local = fields.next()?;
            let remote = fields.next()?;
            let state = fields.next()?;
            if state != "07" || !remote.split(':').next()?.bytes().all(|b| b == b'0') {
                return None;
            }
            let (ip, port) = local.split_once(':')?;
            Some((parse_proc_ip(ip)?, u16::from_str_radix(port, 16).ok()?))
        })
        .collect()
}

/// Listeners from the four tables' text, each (proto, port, scope) once.
pub fn listeners_in(tcp: &[&str], udp: &[&str]) -> Vec<Listener> {
    let mut seen = BTreeSet::new();
    let mut add = |proto, sockets: Vec<(IpAddr, u16)>| {
        for (ip, port) in sockets {
            if port == 0 {
                continue;
            }
            if let Some(scope) = scope_of(&ip) {
                seen.insert(Listener { proto, port, scope });
            }
        }
    };
    for text in tcp {
        add(Proto::Tcp, parse_tcp_listeners(text));
    }
    for text in udp {
        add(Proto::Udp, parse_udp_bound(text));
    }
    seen.into_iter().take(MAX_LISTENERS).collect()
}

pub fn listeners() -> Vec<Listener> {
    let read = |path: &str| std::fs::read_to_string(path).unwrap_or_default();
    let (tcp, tcp6, udp, udp6) = (
        read("/proc/net/tcp"),
        read("/proc/net/tcp6"),
        read("/proc/net/udp"),
        read("/proc/net/udp6"),
    );
    listeners_in(&[&tcp, &tcp6], &[&udp, &udp6])
}

/// One security update waiting.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PendingUpdate {
    pub package: String,
    pub installed: String,
    pub candidate: String,
    /// The source package and its installed version, as security data files
    /// them; none when dpkg did not say.
    pub source: Option<String>,
    pub source_version: Option<String>,
}

/// The security updates in `apt-get -s` output: an `Inst` line from a
/// security archive, `Inst <package> [<installed>] (<candidate> <archives> [<arch>])`.
/// A new package (no `[installed]`, a new kernel's image) is not an update
/// of anything installed and is left out.
pub fn security_updates_in(simulation: &str) -> Vec<(String, String, String)> {
    let mut out: Vec<(String, String, String)> = simulation
        .lines()
        .filter(|l| l.starts_with("Inst ") && l.to_ascii_lowercase().contains("-security"))
        .filter_map(|line| {
            let rest = line.strip_prefix("Inst ")?;
            let (package, rest) = rest.split_once(' ')?;
            let installed = rest.strip_prefix('[')?.split_once(']')?.0;
            let candidate = rest.split_once('(')?.1.split_whitespace().next()?;
            let plain = |s: &str| {
                !s.is_empty()
                    && s.len() <= 128
                    && s.bytes()
                        .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
            };
            (plain(package) && plain(installed) && plain(candidate)).then(|| {
                (
                    package.to_string(),
                    installed.to_string(),
                    candidate.to_string(),
                )
            })
        })
        .collect();
    out.sort();
    out.dedup();
    out.truncate(MAX_UPDATES);
    out
}

/// `dpkg-query -W -f '${Package}\t${source:Package}\t${source:Version}\n'`
/// output, by binary package.
pub fn sources_in(answer: &str) -> std::collections::HashMap<String, (String, String)> {
    answer
        .lines()
        .filter_map(|line| {
            let mut fields = line.split('\t');
            let package = fields.next()?.split(':').next()?.trim();
            let source = fields.next()?.trim();
            let version = fields.next()?.trim();
            (!package.is_empty() && !source.is_empty() && !version.is_empty()).then(|| {
                (
                    package.to_string(),
                    (source.to_string(), version.to_string()),
                )
            })
        })
        .collect()
}

fn ask_sources(packages: &[&str]) -> std::collections::HashMap<String, (String, String)> {
    if packages.is_empty() || !Path::new(DPKG_QUERY).exists() {
        return Default::default();
    }
    let mut args = vec![
        "-W",
        "-f",
        "${Package}\t${source:Package}\t${source:Version}\n",
    ];
    args.extend_from_slice(packages);
    crate::features::command::output_within(DPKG_QUERY, &args, DPKG_TIMEOUT, MAX_DPKG_BYTES)
        .map(|out| sources_in(&out))
        .unwrap_or_default()
}

/// One answer: when it was asked, what apt read then, and what it said.
type Answer = (Instant, [Option<SystemTime>; 2], Option<Vec<PendingUpdate>>);

/// The updates source: the last answer, and what it was read from.
#[derive(Default)]
pub struct Reader {
    last: Option<Answer>,
}

impl Reader {
    pub fn updates(&mut self, now: Instant) -> Option<Vec<PendingUpdate>> {
        let stamps = upkeep::watched_stamps();
        if let Some((at, read, updates)) = &self.last {
            if *read == stamps && now.duration_since(*at) < REFRESH {
                return updates.clone();
            }
        }
        let updates = upkeep::ask_apt_simulation().map(|simulation| {
            let found = security_updates_in(&simulation);
            let names: Vec<&str> = found.iter().map(|(p, _, _)| p.as_str()).collect();
            let sources = ask_sources(&names);
            found
                .into_iter()
                .map(|(package, installed, candidate)| {
                    let source = sources.get(&package).cloned();
                    PendingUpdate {
                        source: source.as_ref().map(|(s, _)| s.clone()),
                        source_version: source.map(|(_, v)| v),
                        package,
                        installed,
                        candidate,
                    }
                })
                .collect()
        });
        self.last = Some((now, stamps, updates.clone()));
        updates
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Kernel {
    pub running: String,
    /// The newest release with an image in `/boot`; none where `/boot`
    /// holds none the agent can read (a container, a firmware kernel).
    pub newest: Option<String>,
}

/// A kernel release split for ordering: runs of digits compare as numbers,
/// the rest as text (`6.8.0-51-generic` after `6.8.0-9-generic`).
fn release_key(release: &str) -> Vec<(u64, String)> {
    let mut key = Vec::new();
    let mut digits = String::new();
    let mut text = String::new();
    for c in release.chars() {
        if c.is_ascii_digit() {
            if !text.is_empty() {
                key.push((0, std::mem::take(&mut text)));
            }
            digits.push(c);
        } else {
            if !digits.is_empty() {
                key.push((digits.parse().unwrap_or(u64::MAX), String::new()));
                digits.clear();
            }
            text.push(c);
        }
    }
    if !digits.is_empty() {
        key.push((digits.parse().unwrap_or(u64::MAX), String::new()));
    }
    if !text.is_empty() {
        key.push((0, text));
    }
    key
}

/// The newest release among `/boot`'s file names (`vmlinuz-<release>`).
pub fn newest_release<'a>(names: impl Iterator<Item = &'a str>) -> Option<String> {
    names
        .filter_map(|name| name.strip_prefix("vmlinuz-"))
        .filter(|r| !r.is_empty() && !r.ends_with(".old") && !r.contains("rescue"))
        .max_by_key(|r| release_key(r))
        .map(str::to_string)
}

pub fn kernel() -> Option<Kernel> {
    let running = std::fs::read_to_string("/proc/sys/kernel/osrelease").ok()?;
    let running = running.trim().to_string();
    if running.is_empty() {
        return None;
    }
    let names: Vec<String> = std::fs::read_dir("/boot")
        .map(|dir| {
            dir.filter_map(|e| e.ok()?.file_name().into_string().ok())
                .collect()
        })
        .unwrap_or_default();
    Some(Kernel {
        running,
        newest: newest_release(names.iter().map(String::as_str)),
    })
}

/// Whether the host asks for a reboot; none where nothing would say so
/// (no apt: Debian's packages are what write the flag).
pub fn reboot_required() -> Option<bool> {
    Path::new("/usr/bin/apt-get")
        .exists()
        .then(|| Path::new("/var/run/reboot-required").exists())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0000000000000000 100 0 0 10 0
   1: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2 1 0000000000000000 100 0 0 10 0
   2: 0101A8C0:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 3 1 0000000000000000 100 0 0 10 0
   3: 22B8A8C6:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4 1 0000000000000000 100 0 0 10 0
   4: 00000000:0016 0A01A8C0:D431 01 00000000:00000000 00:00000000 00000000     0        0 5 1 0000000000000000 100 0 0 10 0
";
    const UDP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   0: 00000000:CA6C 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 6 2 0000000000000000 0
   1: 3500007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   101        0 7 2 0000000000000000 0
   2: 00000000:A1B2 0A01A8C0:0035 01 00000000:00000000 00:00000000 00000000     0        0 8 2 0000000000000000 0
";
    const TCP6: &str = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 9 1 0000000000000000 100 0 0 10 0
   1: 00000000000000000000000001000000:0277 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 10 1 0000000000000000 100 0 0 10 0
";

    #[test]
    fn only_every_address_and_public_ones_count() {
        let found = listeners_in(&[TCP, TCP6], &[UDP]);
        assert_eq!(
            found,
            vec![
                Listener {
                    proto: Proto::Tcp,
                    port: 22,
                    scope: Scope::Wildcard
                },
                Listener {
                    proto: Proto::Tcp,
                    port: 80,
                    scope: Scope::Wildcard
                },
                Listener {
                    proto: Proto::Tcp,
                    port: 443,
                    scope: Scope::Public
                },
                Listener {
                    proto: Proto::Udp,
                    port: 51820,
                    scope: Scope::Wildcard
                },
            ]
        );
    }

    const APT: &str = "NOTE: This is only a simulation!
Inst bsdutils [1:2.39.3-9ubuntu6.6] (1:2.39.3-9ubuntu6.7 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
Inst tar [1.35+dfsg-3ubuntu0.4] (1.35+dfsg-3ubuntu0.5 Ubuntu:24.04/noble-updates [amd64])
Inst linux-image-6.8.0-51-generic (6.8.0-51.52 Ubuntu:24.04/noble-security [amd64])
Inst openssl [3.0.11-1~deb12u2] (3.0.15-1~deb12u1 Debian-Security:12/stable-security [amd64])
Conf openssl (3.0.15-1~deb12u1 Debian-Security:12/stable-security [amd64])
";

    #[test]
    fn security_updates_are_upgrades_from_a_security_archive() {
        assert_eq!(
            security_updates_in(APT),
            vec![
                (
                    "bsdutils".to_string(),
                    "1:2.39.3-9ubuntu6.6".to_string(),
                    "1:2.39.3-9ubuntu6.7".to_string()
                ),
                (
                    "openssl".to_string(),
                    "3.0.11-1~deb12u2".to_string(),
                    "3.0.15-1~deb12u1".to_string()
                ),
            ]
        );
        assert!(security_updates_in("").is_empty());
    }

    #[test]
    fn dpkg_names_each_package_s_source() {
        let sources = sources_in(
            "bsdutils\tutil-linux\t2.39.3-9ubuntu6.6\nlibssl3:amd64\topenssl\t3.0.11-1~deb12u2\nbroken\n",
        );
        assert_eq!(
            sources.get("bsdutils"),
            Some(&("util-linux".to_string(), "2.39.3-9ubuntu6.6".to_string()))
        );
        assert_eq!(sources.get("libssl3").unwrap().0, "openssl");
        assert_eq!(sources.len(), 2);
    }

    #[test]
    fn the_newest_kernel_is_ordered_by_number() {
        let names = [
            "vmlinuz-6.8.0-9-generic",
            "vmlinuz-6.8.0-51-generic",
            "vmlinuz-6.8.0-49-generic",
            "vmlinuz-6.8.0-51-generic.old",
            "initrd.img-6.8.0-51-generic",
            "vmlinuz-0-rescue-abc",
        ];
        assert_eq!(
            newest_release(names.into_iter()),
            Some("6.8.0-51-generic".to_string())
        );
        assert_eq!(newest_release(["config-6.1"].into_iter()), None);
    }
}
