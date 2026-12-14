//! Monitor only (owner, 2026-12-06): root's lock on everything the platform
//! could ask this host to do.
//!
//! With `CONNLOG_MONITOR_ONLY=true` in the root-only agent.conf the agent
//! reports and updates itself, and nothing else:
//!
//! | What the platform could ask | With the lock |
//! | --- | --- |
//! | reboot the host | refused, as if `CONNLOG_ALLOW_REMOTE_REBOOT` were off |
//! | remove the agent (`uninstall: true`, HTTP 410) | refused; the install stays |
//! | run a quick action | none is published, polled for or run |
//! | discovery, probes, sweeps, traces | the ceiling is `off` |
//! | checks | off |
//! | Wake-on-LAN | off, whatever `CONNLOG_ALLOW_WAKE` says |
//!
//! It wins over every other line of the file, so one line is the whole
//! answer to "what can ConnLog do here". What the host itself decided to
//! send (hostname, crash reports, the BMC, the integrations in
//! `integrations.d`) is reporting and stays as set; signed updates stay too,
//! under `CONNLOG_HOLD_UPDATES` as before.
//!
//! The file is root-only, so neither the platform nor the running agent can
//! lift the lock. The root-side systemd hook reads the same line before it
//! reboots or removes anything (`install::linux::SYSTEMD_SERVICE`): the
//! markers it acts on are writable by the service account, and a compromised
//! agent process must not be able to do what the lock forbids.

/// The agent.conf key, as `install` and `config` write it.
pub const CONF_MONITOR_ONLY: &str = "CONNLOG_MONITOR_ONLY";
/// `X-Monitor-Only` on every heartbeat the daemon sends, so the console can
/// say so and stop offering what this host refuses.
pub const MONITOR_ONLY_HEADER: &str = "X-Monitor-Only";
pub const MONITOR_ONLY_ENABLED: &str = "enabled";
pub const MONITOR_ONLY_DISABLED: &str = "disabled";
