//! A host's upkeep (J.13): how many package updates wait, how many of them
//! are security updates, and whether the host asks for a reboot. Debian and
//! Ubuntu only for now: `apt-get -s dist-upgrade` answers any user (it
//! simulates, from the package lists the system already downloaded, and
//! takes no lock), and `/var/run/reboot-required` is what their packages
//! write when a new kernel or library needs one. A host without apt sends
//! none of the three, which the console shows as not reported, never as up
//! to date.
//!
//! Asking apt costs a few seconds of CPU, so it is asked again only when
//! what it reads changed (the package database, after an install or an
//! upgrade; the lists, after `apt update`) or every [`REFRESH`]; each
//! minute between sends the last answer.

use std::path::Path;
use std::time::{Duration, Instant, SystemTime};

use super::{Series, Source, Toggles, REBOOT_REQUIRED, UPDATES_PENDING, UPDATES_SECURITY};

const APT_GET: &str = "/usr/bin/apt-get";
const REBOOT_FLAG: &str = "/var/run/reboot-required";
/// What apt reads: a change to either asks it again.
const WATCHED: [&str; 2] = ["/var/lib/dpkg/status", "/var/lib/apt/lists"];
const REFRESH: Duration = Duration::from_secs(6 * 60 * 60);
const TIMEOUT: Duration = Duration::from_secs(30);
/// An `Inst` line is about 150 bytes: room for thousands.
const MAX_ANSWER_BYTES: u64 = 2 * 1024 * 1024;

/// Pending updates, and how many come from a security archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Pending {
    pub all: usize,
    pub security: usize,
}

/// The updates in `apt-get -s` output: one `Inst` line each, a security one
/// when the archive it comes from is (`noble-security`,
/// `Debian-Security:12/stable-security`).
pub(super) fn pending_in(simulation: &str) -> Pending {
    let mut pending = Pending {
        all: 0,
        security: 0,
    };
    for line in simulation.lines().filter(|l| l.starts_with("Inst ")) {
        pending.all += 1;
        if line.to_ascii_lowercase().contains("-security") {
            pending.security += 1;
        }
    }
    pending
}

/// What `apt-get -s dist-upgrade` answers; none without apt. The security
/// report reads the same answer for the updates themselves.
pub(crate) fn ask_apt_simulation() -> Option<String> {
    if !Path::new(APT_GET).exists() {
        return None;
    }
    crate::features::command::output_within(
        APT_GET,
        &["-o", "Debug::NoLocking=1", "-s", "-qq", "dist-upgrade"],
        TIMEOUT,
        MAX_ANSWER_BYTES,
    )
}

fn ask_apt() -> Option<Pending> {
    ask_apt_simulation().map(|out| pending_in(&out))
}

fn modified(path: &str) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

/// When what apt reads last changed: a different answer means ask again.
pub(crate) fn watched_stamps() -> [Option<SystemTime>; 2] {
    WATCHED.map(modified)
}

/// The upkeep source: the last answer, and what it was read from.
#[derive(Default)]
pub(super) struct Upkeep {
    /// Kept when apt did not answer too, so a host where it fails is not
    /// asked again every minute.
    last: Option<(Instant, [Option<SystemTime>; 2], Option<Pending>)>,
}

impl Upkeep {
    /// This minute's count: the last one while nothing it read changed and
    /// it is younger than `REFRESH`, else apt's answer now.
    fn pending(&mut self, now: Instant) -> Option<Pending> {
        let stamps = watched_stamps();
        if let Some((at, read, pending)) = self.last {
            if read == stamps && now.duration_since(at) < REFRESH {
                return pending;
            }
        }
        let pending = ask_apt();
        self.last = Some((now, stamps, pending));
        pending
    }
}

/// One minute's series: the counts, then the reboot flag.
pub(super) fn series_of(pending: Pending, reboot_required: bool, out: &mut Vec<Series>) {
    out.push(Series::new(
        REBOOT_REQUIRED,
        None,
        f64::from(u8::from(reboot_required)),
    ));
    out.push(Series::new(UPDATES_PENDING, None, pending.all as f64));
    out.push(Series::new(UPDATES_SECURITY, None, pending.security as f64));
}

impl Source for Upkeep {
    fn label(&self) -> &'static str {
        "apt-get -s dist-upgrade"
    }

    fn sample(&mut self, now: Instant, _toggles: Toggles, out: &mut Vec<Series>) {
        if !Path::new(APT_GET).exists() {
            return;
        }
        if let Some(pending) = self.pending(now) {
            series_of(pending, Path::new(REBOOT_FLAG).exists(), out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UBUNTU: &str = "NOTE: This is only a simulation!
Inst bsdutils [1:2.39.3-9ubuntu6.6] (1:2.39.3-9ubuntu6.7 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
Inst tar [1.35+dfsg-3ubuntu0.4] (1.35+dfsg-3ubuntu0.5 Ubuntu:24.04/noble-updates [amd64])
Conf bsdutils (1:2.39.3-9ubuntu6.7 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
Inst openssl [3.0.11-1~deb12u2] (3.0.15-1~deb12u1 Debian-Security:12/stable-security [amd64])
";

    #[test]
    fn counts_each_update_once_and_the_security_ones() {
        assert_eq!(
            pending_in(UBUNTU),
            Pending {
                all: 3,
                security: 2
            }
        );
        assert_eq!(
            pending_in(""),
            Pending {
                all: 0,
                security: 0
            }
        );
    }

    #[test]
    fn sends_the_flag_and_both_counts() {
        let mut out = Vec::new();
        series_of(
            Pending {
                all: 3,
                security: 2,
            },
            true,
            &mut out,
        );
        let sent: Vec<(&str, f64)> = out.iter().map(|s| (s.name.name, s.value)).collect();
        assert_eq!(
            sent,
            [
                ("system.reboot_required", 1.0),
                ("updates.pending", 3.0),
                ("updates.security", 2.0)
            ]
        );
    }

    /// Against this machine's apt, where there is one: `cargo test -- --ignored upkeep`.
    #[test]
    #[ignore = "needs apt"]
    fn asks_the_apt_on_this_machine() {
        let pending = ask_apt().expect("apt-get answered");
        assert!(pending.security <= pending.all);
    }
}
