//! Failed systemd units (M.7): how many are in the failed state now, and
//! which. Asked of `systemctl`, which answers anyone, with a deadline: a
//! D-Bus client would cost the binary an async runtime. A host without
//! systemd (a container image, another init) sends nothing, which the
//! console shows as "not reported", never as "none failed".

use std::collections::BTreeMap;
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use super::{
    Series, Source, Toggles, MAX_LABEL_VALUE_BYTES, SYSTEMD_FAILED_UNITS, SYSTEMD_UNIT_FAILED,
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

/// What `systemctl` says is failed; none when it is absent, slow or refuses.
fn failed_now() -> Option<Vec<String>> {
    let mut child = Command::new("systemctl")
        .args([
            "list-units",
            "--state=failed",
            "--plain",
            "--no-legend",
            "--no-pager",
        ])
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
    Some(parse(&String::from_utf8_lossy(&out)))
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
}
