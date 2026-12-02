//! What `connlog-agent status` says first: the service, the last heartbeat
//! and the one thing to do next, in a few lines a person reads at a glance.
//! systemd's own output still follows it.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::features::heartbeat_telemetry::{self as telemetry, TelemetryEvent};

/// The service as systemd has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Service {
    NotInstalled,
    /// Installed and not running: systemd's word for it (`inactive`, `failed`).
    Stopped(String),
    Running {
        /// How long it has been up, when systemd says.
        for_secs: Option<u64>,
        /// How many times systemd has restarted it since it was last started
        /// by hand.
        restarts: u32,
    },
}

/// The newest heartbeat the agent's own record holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Heartbeat {
    /// The record is the service account's: this user cannot read it.
    NotReadable,
    /// Nothing in the last day.
    None,
    Accepted {
        ago_secs: u64,
    },
    Failed {
        ago_secs: u64,
        http_status: Option<u16>,
        category: Option<String>,
        /// When one was last accepted, if any in the last day.
        accepted_ago_secs: Option<u64>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub version: &'static str,
    pub service: Service,
    pub heartbeat: Heartbeat,
    /// Whether the installed unit is the one this binary carries.
    pub unit_current: bool,
}

/// A span as a person says it: `14s`, `3m`, `2h 5m`, `4d 1h`.
pub fn span(secs: u64) -> String {
    match secs {
        0..=59 => format!("{secs}s"),
        60..=3599 => format!("{}m", secs / 60),
        3600..=86_399 => format!("{}h {}m", secs / 3600, secs % 3600 / 60),
        _ => format!("{}d {}h", secs / 86_400, secs % 86_400 / 3600),
    }
}

fn service_line(service: &Service) -> String {
    match service {
        Service::NotInstalled => "not installed".to_string(),
        Service::Stopped(state) => format!("not running ({state})"),
        Service::Running { for_secs, restarts } => {
            let mut line = match for_secs {
                Some(secs) => format!("running for {}", span(*secs)),
                None => "running".to_string(),
            };
            if *restarts > 0 {
                line.push_str(&format!(", restarted {restarts} times by systemd"));
            }
            line
        }
    }
}

fn refusal(http_status: Option<u16>, category: Option<&str>) -> String {
    match http_status {
        Some(401) => "the token was refused (401)".to_string(),
        Some(410) => "this server was removed in ConnLog (410)".to_string(),
        Some(423) => "this server is disabled in ConnLog (423)".to_string(),
        Some(429) => "ConnLog asked the agent to slow down (429)".to_string(),
        Some(status) => format!("ConnLog answered {status}"),
        None => match category {
            Some(category) => format!("ConnLog could not be reached ({category})"),
            None => "ConnLog could not be reached".to_string(),
        },
    }
}

fn heartbeat_line(heartbeat: &Heartbeat) -> String {
    match heartbeat {
        Heartbeat::NotReadable => "not shown: run with sudo to read the agent's record".to_string(),
        Heartbeat::None => "none in the last day".to_string(),
        Heartbeat::Accepted { ago_secs } => format!("accepted {} ago", span(*ago_secs)),
        Heartbeat::Failed {
            ago_secs,
            http_status,
            category,
            accepted_ago_secs,
        } => {
            let last = match accepted_ago_secs {
                Some(secs) => format!("last accepted {} ago", span(*secs)),
                None => "none accepted in the last day".to_string(),
            };
            format!(
                "failing: {}, {} ago; {last}",
                refusal(*http_status, category.as_deref()),
                span(*ago_secs)
            )
        }
    }
}

/// The one thing to do next; none when nothing is wrong.
pub fn next_step(status: &Status) -> Option<String> {
    match &status.service {
        Service::NotInstalled => {
            return Some("sudo CONNLOG_TOKEN=<token> connlog-agent install".to_string())
        }
        Service::Stopped(_) => {
            return Some(
                "sudo systemctl start connlog-agent    (why it stopped: journalctl -u connlog-agent -n 50)"
                    .to_string(),
            )
        }
        Service::Running { .. } => {}
    }
    if let Heartbeat::Failed { http_status, .. } = &status.heartbeat {
        return Some(match http_status {
            Some(401) => {
                "if the token was rotated: sudo CONNLOG_TOKEN=<new token> connlog-agent install"
                    .to_string()
            }
            Some(423) => "enable this server in the ConnLog console".to_string(),
            Some(410) => {
                "this server was removed in the console; the agent uninstalls itself".to_string()
            }
            _ => "sudo connlog-agent diagnostics heartbeats".to_string(),
        });
    }
    if !status.unit_current {
        return Some("sudo connlog-agent refresh-service".to_string());
    }
    None
}

/// The summary, as printed.
pub fn render(status: &Status) -> String {
    let mut out = format!("ConnLog agent {}\n\n", status.version);
    out.push_str(&format!(
        "  Service         {}\n",
        service_line(&status.service)
    ));
    if status.service != Service::NotInstalled {
        out.push_str(&format!(
            "  Last heartbeat  {}\n",
            heartbeat_line(&status.heartbeat)
        ));
        out.push_str(&format!(
            "  Service file    {}\n",
            if status.unit_current {
                "up to date"
            } else {
                "older than this binary"
            }
        ));
    }
    match next_step(status) {
        Some(step) => out.push_str(&format!("\n  Next: {step}\n")),
        None => out.push_str("\n  Nothing needs doing.\n"),
    }
    out
}

/// The newest heartbeat among a day's events, oldest first.
pub fn heartbeat_of(events: &[TelemetryEvent], now: SystemTime) -> Heartbeat {
    let now_ms = now
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let ago = |event: &TelemetryEvent| (now_ms.saturating_sub(event.ts_unix_ms) / 1000) as u64;
    let accepted = events.iter().rev().find(|e| e.outcome == "accepted");
    let failed = events.iter().rev().find(|e| e.outcome == "failed");
    match (accepted, failed) {
        (None, None) => Heartbeat::None,
        (Some(ok), Some(bad)) if ok.ts_unix_ms >= bad.ts_unix_ms => {
            Heartbeat::Accepted { ago_secs: ago(ok) }
        }
        (Some(ok), None) => Heartbeat::Accepted { ago_secs: ago(ok) },
        (ok, Some(bad)) => Heartbeat::Failed {
            ago_secs: ago(bad),
            http_status: bad.http_status,
            category: bad.error_category.clone(),
            accepted_ago_secs: ok.map(ago),
        },
    }
}

/// The last day of the agent's own record.
pub fn read_heartbeat(now: SystemTime) -> Heartbeat {
    let dir = telemetry::default_state_dir();
    if std::fs::read_dir(&dir).is_err() && dir.exists() {
        return Heartbeat::NotReadable;
    }
    let loaded = telemetry::load_events(&dir, Duration::from_secs(86_400), 5000, now);
    if loaded.unreadable {
        return Heartbeat::NotReadable;
    }
    heartbeat_of(&loaded.events, now)
}

/// The service from `systemctl show`'s `Key=Value` lines and the host's
/// uptime in seconds.
pub fn service_of(show: &str, uptime_secs: Option<u64>) -> Service {
    let value = |key: &str| {
        show.lines()
            .find_map(|line| line.strip_prefix(key)?.strip_prefix('='))
            .unwrap_or("")
    };
    if value("LoadState") != "loaded" {
        return Service::NotInstalled;
    }
    let state = value("ActiveState");
    if state != "active" {
        return Service::Stopped(if state.is_empty() { "unknown" } else { state }.to_string());
    }
    let entered_secs = value("ActiveEnterTimestampMonotonic")
        .parse::<u64>()
        .ok()
        .filter(|micros| *micros > 0)
        .map(|micros| micros / 1_000_000);
    Service::Running {
        for_secs: uptime_secs
            .zip(entered_secs)
            .map(|(up, entered)| up.saturating_sub(entered)),
        restarts: value("NRestarts").parse().unwrap_or(0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(service: Service, heartbeat: Heartbeat, unit_current: bool) -> Status {
        Status {
            version: "1.29.0",
            service,
            heartbeat,
            unit_current,
        }
    }

    const RUNNING: Service = Service::Running {
        for_secs: Some(11_520),
        restarts: 0,
    };

    #[test]
    fn a_healthy_agent_reads_in_four_lines_with_nothing_to_do() {
        let text = render(&status(RUNNING, Heartbeat::Accepted { ago_secs: 14 }, true));
        assert_eq!(
            text,
            "ConnLog agent 1.29.0\n\n  Service         running for 3h 12m\n  Last heartbeat  accepted 14s ago\n  Service file    up to date\n\n  Nothing needs doing.\n"
        );
    }

    #[test]
    fn the_next_step_is_the_first_thing_that_is_wrong() {
        let failed = |http_status| Heartbeat::Failed {
            ago_secs: 30,
            http_status,
            category: Some("network_error".into()),
            accepted_ago_secs: Some(7200),
        };
        let step = |s: Status| next_step(&s).unwrap();
        assert!(step(status(Service::NotInstalled, Heartbeat::None, false)).contains("install"));
        assert!(step(status(
            Service::Stopped("failed".into()),
            failed(None),
            false
        ))
        .contains("systemctl start"));
        assert!(step(status(RUNNING, failed(Some(401)), false)).contains("CONNLOG_TOKEN"));
        assert!(step(status(RUNNING, failed(Some(423)), true)).contains("enable this server"));
        assert!(step(status(RUNNING, failed(None), true)).contains("diagnostics heartbeats"));
        assert!(
            step(status(RUNNING, Heartbeat::Accepted { ago_secs: 5 }, false))
                .contains("refresh-service")
        );

        let text = render(&status(RUNNING, failed(None), true));
        assert!(text.contains(
            "failing: ConnLog could not be reached (network_error), 30s ago; last accepted 2h 0m ago"
        ));
        let text = render(&status(RUNNING, failed(Some(423)), true));
        assert!(text.contains("this server is disabled in ConnLog (423)"));
    }

    #[test]
    fn reads_the_service_from_systemctl_show() {
        let show = "LoadState=loaded\nActiveState=active\nSubState=running\nNRestarts=2\nActiveEnterTimestampMonotonic=100000000\n";
        assert_eq!(
            service_of(show, Some(400)),
            Service::Running {
                for_secs: Some(300),
                restarts: 2
            }
        );
        assert_eq!(
            service_of("LoadState=loaded\nActiveState=failed\n", None),
            Service::Stopped("failed".into())
        );
        assert_eq!(
            service_of("LoadState=not-found\nActiveState=inactive\n", None),
            Service::NotInstalled
        );
        assert_eq!(service_of("", None), Service::NotInstalled);
        assert_eq!(
            service_line(&Service::Running {
                for_secs: None,
                restarts: 3
            }),
            "running, restarted 3 times by systemd"
        );
    }

    #[test]
    fn spans_read_as_a_person_says_them() {
        assert_eq!(span(0), "0s");
        assert_eq!(span(59), "59s");
        assert_eq!(span(60), "1m");
        assert_eq!(span(3_600), "1h 0m");
        assert_eq!(span(90_000), "1d 1h");
    }
}
