//! Failed systemd units (M.7): how many are in the failed state now, and
//! which. Asked of `systemctl`, which answers anyone, with a deadline: a
//! D-Bus client would cost the binary an async runtime. A host without
//! systemd (a container image, another init) sends nothing, which the
//! console shows as "not reported", never as "none failed".
//!
//! And the units a host's administrator names in agent.conf
//! (`CONNLOG_WATCH_UNITS`, `connlog-agent config set watch-units=…`): for
//! each, every minute, whether it is running (`systemd.unit_active`, 1 or
//! 0) and how many times systemd restarted it since the last minute
//! (`systemd.unit_restarts`). A unit stopped on purpose is not failed, so
//! only a watched one says that something meant to run does not.

use std::collections::BTreeMap;
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use super::{
    Series, Source, Toggles, MAX_LABEL_VALUE_BYTES, SYSTEMD_FAILED_UNITS, SYSTEMD_UNIT_ACTIVE,
    SYSTEMD_UNIT_FAILED, SYSTEMD_UNIT_RESTARTS,
};

/// How many units an upload names: the platform's cap for the name.
pub const MAX_UNITS: usize = 20;
const TIMEOUT: Duration = Duration::from_secs(2);
/// A unit that is no longer failed is sent as 0 this many times, so the
/// console sees it clear even when an upload is lost.
const CLEARED_FOR: u8 = 5;

/// The unit names in `systemctl list-units --state=failed --plain --no-legend`.
pub(super) fn parse(output: &str) -> Vec<String> {
    let mut units: Vec<String> = output
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let first = words.next()?;
            // Without --plain a failed unit is led by a bullet.
            let name = if first.contains('.') {
                first
            } else {
                words.next()?
            };
            (name.contains('.')
                && name.len() <= MAX_LABEL_VALUE_BYTES
                && !name.chars().any(char::is_control))
            .then(|| name.to_string())
        })
        .collect();
    units.sort();
    units.dedup();
    units
}

/// `systemctl`'s answer to `args`, at most 64 KiB of it; none when it is
/// absent, slow or refuses.
fn systemctl(args: &[&str]) -> Option<String> {
    let mut child = Command::new("systemctl")
        .args(args)
        .env_clear()
        .env("PATH", crate::platform::SAFE_PATH)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let deadline = Instant::now() + TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(25)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    if !status.success() {
        return None;
    }
    let mut out = Vec::new();
    child
        .stdout
        .take()?
        .take(64 * 1024)
        .read_to_end(&mut out)
        .ok()?;
    Some(String::from_utf8_lossy(&out).into_owned())
}

/// What `systemctl` says is failed; none when it is absent, slow or refuses.
fn failed_now() -> Option<Vec<String>> {
    systemctl(&[
        "list-units",
        "--state=failed",
        "--plain",
        "--no-legend",
        "--no-pager",
    ])
    .map(|out| parse(&out))
}

/// The failed-units source. It remembers which units it named, to say once
/// more that each has cleared.
#[derive(Default)]
pub(super) struct FailedUnits {
    /// Units recently sent as failed and not failed now, with how many more
    /// times to send them as 0.
    cleared: BTreeMap<String, u8>,
    named: Vec<String>,
}

impl FailedUnits {
    /// One minute's series from what is failed now.
    pub(super) fn series_of(&mut self, failed: Vec<String>, out: &mut Vec<Series>) {
        out.push(Series::new(SYSTEMD_FAILED_UNITS, None, failed.len() as f64));

        for unit in &self.named {
            if !failed.contains(unit) {
                self.cleared.insert(unit.clone(), CLEARED_FOR);
            }
        }
        let named: Vec<String> = failed.into_iter().take(MAX_UNITS).collect();
        for unit in &named {
            self.cleared.remove(unit);
            out.push(Series::new(SYSTEMD_UNIT_FAILED, Some(unit.clone()), 1.0));
        }
        let room = MAX_UNITS - named.len();
        for (unit, left) in self.cleared.iter_mut().take(room) {
            out.push(Series::new(SYSTEMD_UNIT_FAILED, Some(unit.clone()), 0.0));
            *left -= 1;
        }
        self.cleared.retain(|_, left| *left > 0);
        self.named = named;
    }
}

impl Source for FailedUnits {
    fn label(&self) -> &'static str {
        "systemctl list-units --state=failed"
    }

    fn sample(&mut self, _now: Instant, _toggles: Toggles, out: &mut Vec<Series>) {
        if let Some(failed) = failed_now() {
            self.series_of(failed, out);
        }
    }
}

// ── Watched units ────────────────────────────────────────────────────────

/// Its line in agent.conf.
pub const CONF_WATCH_UNITS: &str = "CONNLOG_WATCH_UNITS";
/// How many units a host may watch: two series each, inside its budget.
pub const MAX_WATCHED: usize = 8;

/// One unit name as `systemctl` takes it: `nginx` is `nginx.service`.
/// Refused: anything but the characters systemd allows in a name, a name
/// that starts with `-` (it would read as an option), and one longer than a
/// label value.
fn unit_name(word: &str) -> Result<String, String> {
    let name = if word.contains('.') {
        word.to_string()
    } else {
        format!("{word}.service")
    };
    let allowed = |c: char| c.is_ascii_alphanumeric() || ":_.@-\\".contains(c);
    if word.is_empty()
        || word.starts_with('-')
        || name.len() > MAX_LABEL_VALUE_BYTES
        || !name.chars().all(allowed)
    {
        return Err(format!("{word:?} is not a systemd unit name"));
    }
    Ok(name)
}

/// The units `CONNLOG_WATCH_UNITS` names, separated by commas or spaces, in
/// order and once each: what `config set` writes, refusing any it would
/// not watch and more than `MAX_WATCHED`.
pub fn parse_watched(raw: &str) -> Result<Vec<String>, String> {
    let mut units: Vec<String> = Vec::new();
    for word in raw.split([',', ' ', '\t']).filter(|w| !w.is_empty()) {
        let name = unit_name(word)?;
        if !units.contains(&name) {
            units.push(name);
        }
    }
    if units.len() > MAX_WATCHED {
        return Err(format!(
            "at most {MAX_WATCHED} units are watched, not {}",
            units.len()
        ));
    }
    Ok(units)
}

/// What the agent watches of a line `parse_watched` would refuse: the
/// names it can watch, the first `MAX_WATCHED` of them.
pub fn watched_of(raw: Option<&str>) -> Vec<String> {
    let mut units: Vec<String> = Vec::new();
    for word in raw.unwrap_or_default().split([',', ' ', '\t']) {
        if let Ok(name) = unit_name(word) {
            if !units.contains(&name) && units.len() < MAX_WATCHED {
                units.push(name);
            }
        }
    }
    units
}

/// One unit's state, from its block of `systemctl show`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct UnitState {
    pub running: bool,
    /// systemd's own count of its automatic restarts (systemd 235 and later).
    pub restarts: Option<u64>,
}

/// The blocks of `systemctl show -p ActiveState,SubState,NRestarts -- a b`,
/// one per unit asked for, in that order. Running is `active` or
/// `reloading`, or `activating` other than waiting to restart after a crash
/// (`auto-restart`), so a unit in a crash loop reads as not running.
pub(super) fn parse_show(output: &str) -> Vec<UnitState> {
    output
        .split("\n\n")
        .filter(|block| !block.trim().is_empty())
        .map(|block| {
            let get = |key: &str| {
                block
                    .lines()
                    .find_map(|line| line.strip_prefix(key)?.strip_prefix('='))
                    .map(str::trim)
            };
            let active = get("ActiveState").unwrap_or_default();
            let sub = get("SubState").unwrap_or_default();
            UnitState {
                running: matches!(active, "active" | "reloading")
                    || (active == "activating" && sub != "auto-restart"),
                restarts: get("NRestarts").and_then(|n| n.parse().ok()),
            }
        })
        .collect()
}

/// The watched-units source: whether each runs, and its restarts since the
/// minute before, from the counts it last read.
pub(super) struct WatchedUnits {
    units: Vec<String>,
    restarts: BTreeMap<String, u64>,
}

impl WatchedUnits {
    pub(super) fn new(units: Vec<String>) -> Self {
        Self {
            units,
            restarts: BTreeMap::new(),
        }
    }

    /// One minute's series from each unit's state, in `units`' order. A
    /// count that went back (the unit was started by hand, which resets it)
    /// counts from 0; the first reading of a unit sends no restarts.
    pub(super) fn series_of(&mut self, states: &[UnitState], out: &mut Vec<Series>) {
        for (unit, state) in self.units.iter().zip(states) {
            let label = Some(unit.clone());
            out.push(Series::new(
                SYSTEMD_UNIT_ACTIVE,
                label.clone(),
                if state.running { 1.0 } else { 0.0 },
            ));
            let Some(now) = state.restarts else { continue };
            if let Some(before) = self.restarts.insert(unit.clone(), now) {
                let since = if now >= before { now - before } else { now };
                out.push(Series::new(SYSTEMD_UNIT_RESTARTS, label, since as f64));
            }
        }
    }
}

impl Source for WatchedUnits {
    fn label(&self) -> &'static str {
        "systemctl show (watched units)"
    }

    fn sample(&mut self, _now: Instant, _toggles: Toggles, out: &mut Vec<Series>) {
        if self.units.is_empty() {
            return;
        }
        let mut args = vec![
            "show",
            "--no-pager",
            "--property=ActiveState,SubState,NRestarts",
            "--",
        ];
        args.extend(self.units.iter().map(String::as_str));
        let Some(output) = systemctl(&args) else {
            return;
        };
        let states = parse_show(&output);
        // A block missing would pair a unit with another's state.
        if states.len() == self.units.len() {
            self.series_of(&states, out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flags(out: &[Series]) -> Vec<(String, f64)> {
        out.iter()
            .filter(|s| s.name == SYSTEMD_UNIT_FAILED)
            .map(|s| (s.label.clone().unwrap_or_default(), s.value))
            .collect()
    }

    #[test]
    fn reads_unit_names_with_or_without_the_bullet() {
        let plain = "logrotate.service loaded failed failed Rotate log files\n\
                     backup@nightly.service loaded failed failed Nightly backup\n";
        assert_eq!(
            parse(plain),
            ["backup@nightly.service", "logrotate.service"]
        );
        assert_eq!(
            parse("● nginx.service loaded failed failed A web server\n\n"),
            ["nginx.service"]
        );
        assert!(parse("").is_empty());
        assert!(parse("0 loaded units listed.\n").is_empty());
    }

    #[test]
    fn none_failed_is_a_count_of_zero_not_silence() {
        let mut source = FailedUnits::default();
        let mut out = Vec::new();
        source.series_of(Vec::new(), &mut out);
        assert_eq!(out, vec![Series::new(SYSTEMD_FAILED_UNITS, None, 0.0)]);
    }

    #[test]
    fn a_unit_that_recovers_is_sent_as_zero_a_few_times_then_dropped() {
        let mut source = FailedUnits::default();
        let mut out = Vec::new();
        source.series_of(vec!["a.service".into(), "b.service".into()], &mut out);
        assert_eq!(out[0].value, 2.0);
        assert_eq!(
            flags(&out),
            [
                ("a.service".to_string(), 1.0),
                ("b.service".to_string(), 1.0)
            ]
        );

        for _ in 0..CLEARED_FOR {
            let mut out = Vec::new();
            source.series_of(vec!["b.service".into()], &mut out);
            assert_eq!(
                flags(&out),
                [
                    ("b.service".to_string(), 1.0),
                    ("a.service".to_string(), 0.0)
                ]
            );
        }
        let mut out = Vec::new();
        source.series_of(vec!["b.service".into()], &mut out);
        assert_eq!(flags(&out), [("b.service".to_string(), 1.0)]);

        // Failed again before it was dropped: failed, never both.
        source.series_of(Vec::new(), &mut Vec::new());
        let mut out = Vec::new();
        source.series_of(vec!["b.service".into()], &mut out);
        assert_eq!(flags(&out), [("b.service".to_string(), 1.0)]);
    }

    #[test]
    fn the_count_is_all_of_them_and_the_names_at_most_twenty() {
        let mut source = FailedUnits::default();
        let failed: Vec<String> = (0..30).map(|i| format!("unit{i:02}.service")).collect();
        let mut out = Vec::new();
        source.series_of(failed, &mut out);
        assert_eq!(out[0].value, 30.0);
        assert_eq!(flags(&out).len(), MAX_UNITS);
    }

    #[test]
    fn a_watched_unit_is_named_as_systemctl_takes_it() {
        assert_eq!(
            parse_watched("nginx, postgresql@16-main.service  backup.timer,nginx"),
            Ok(vec![
                "nginx.service".to_string(),
                "postgresql@16-main.service".to_string(),
                "backup.timer".to_string(),
            ])
        );
        assert_eq!(parse_watched(""), Ok(vec![]));
        assert!(parse_watched("--all").is_err());
        assert!(parse_watched("nginx;reboot").is_err());
        assert!(parse_watched(&"a".repeat(70)).is_err());
        let nine: Vec<String> = (0..9).map(|i| format!("u{i}")).collect();
        assert!(parse_watched(&nine.join(",")).is_err());
        // What the agent reads at startup: the good ones, the first eight.
        assert_eq!(
            watched_of(Some("nginx,--all,cron")),
            ["nginx.service", "cron.service"]
        );
        assert_eq!(watched_of(Some(&nine.join(","))).len(), MAX_WATCHED);
        assert!(watched_of(None).is_empty());
    }

    #[test]
    fn reads_whether_each_unit_runs_in_the_order_asked() {
        let show = "ActiveState=active\nSubState=running\nNRestarts=0\n\n\
                    NRestarts=4\nActiveState=activating\nSubState=auto-restart\n\n\
                    ActiveState=activating\nSubState=start\nNRestarts=1\n\n\
                    ActiveState=inactive\nSubState=dead\n";
        assert_eq!(
            parse_show(show),
            [
                UnitState {
                    running: true,
                    restarts: Some(0)
                },
                UnitState {
                    running: false,
                    restarts: Some(4)
                },
                UnitState {
                    running: true,
                    restarts: Some(1)
                },
                UnitState {
                    running: false,
                    restarts: None
                },
            ]
        );
    }

    #[test]
    fn restarts_are_counted_from_the_minute_before() {
        let mut source = WatchedUnits::new(vec!["a.service".into(), "b.service".into()]);
        let read = |source: &mut WatchedUnits, a: u64, b_running: bool| {
            let mut out = Vec::new();
            source.series_of(
                &[
                    UnitState {
                        running: true,
                        restarts: Some(a),
                    },
                    UnitState {
                        running: b_running,
                        restarts: None,
                    },
                ],
                &mut out,
            );
            out.iter()
                .map(|s| (s.name.name, s.label.clone().unwrap(), s.value))
                .collect::<Vec<_>>()
        };
        // The first minute has no count to go from.
        assert_eq!(
            read(&mut source, 3, false),
            [
                ("systemd.unit_active", "a.service".to_string(), 1.0),
                ("systemd.unit_active", "b.service".to_string(), 0.0),
            ]
        );
        assert_eq!(read(&mut source, 5, true)[1].2, 2.0);
        assert_eq!(read(&mut source, 5, true)[1].2, 0.0);
        // Started by hand: the count went back to 1.
        assert_eq!(read(&mut source, 1, true)[1].2, 1.0);
    }
}
