//! Optional, bolt-on agent capabilities layered on top of the core
//! heartbeat/transport plumbing at the crate root (`config`, `defaults`,
//! `identity`, `http`, `heartbeat`, `endpoint_assignment`).
//!
//! Nothing here is required for the agent to heartbeat, and each module
//! degrades independently without taking the heartbeat loop down with it —
//! see each module's own doc comment for its specific isolation guarantee
//! (e.g. metrics collection is panic-isolated, telemetry recording is
//! best-effort, the BMC poller runs on its own thread).

pub mod action_cli;
pub mod bmc;
pub mod checks;
pub mod command;
pub mod connections;
pub mod crash_record;
pub mod discovery;
pub mod flight_recorder;
pub mod found;
pub mod heartbeat_telemetry;
pub mod integrations;
pub mod menu;
pub mod metrics;
pub mod monitor_only;
pub mod neighbours;
pub mod netlink;
pub mod network_inventory;
pub mod network_map;
pub mod panic_report;
pub mod postmortem;
pub mod quick_actions;
pub mod reachability;
pub mod remote_reboot;
pub mod routing;
pub mod security;
pub mod series;
pub mod settings;
pub mod smart;
pub mod sweep;
pub mod system_id;
pub mod trace;
pub mod uninstall_notice;
pub mod vlan;
pub mod wake;
