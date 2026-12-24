//! Install / uninstall / status façade.

pub mod completions;
pub mod conf;
pub mod freebsd;
mod linux;
pub mod status;
mod sudo_path;
pub use linux::{
    conf_bool, conf_value, install, print_service_diagnostics, read_agent_conf, refresh_service,
    set_agent_conf_values, set_checks, set_collector, set_hostname_sharing, set_network_map,
    set_postmortem_sharing, set_remote_reboot, set_wake, status, uninstall,
    warn_if_installed_service_stale_once, write_integration_file, SYSTEMD_SERVICE,
    SYSTEMD_SERVICE_PATH,
};
