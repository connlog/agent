//! `connlog-agent integration`: add, list, test and remove the
//! integrations this host reads as a collector. Run as root; a secret is
//! read from standard input, never taken from the command line, where any
//! user on the host could read it in the process list.

use std::io::{BufRead, IsTerminal, Write};
use std::path::Path;

use anyhow::{bail, Context, Result};

use super::{
    https, load_all, opnsense, parse_snmp_url, pinning, proxmox, proxmox_local, read_one, redfish,
    snmp, switch, synology, valid_name, valid_url, Access, CollectorSetting, Integration, Kind,
    State, DIR,
};
use crate::config::IntegrationCommand;

/// `collector`: root's CONNLOG_COLLECTOR, which only stands in the way of a
/// new integration when it is `false`.
pub fn run(command: IntegrationCommand, collector: CollectorSetting) -> Result<()> {
    // In the Docker image the agent's own unprivileged user owns the
    // integrations' volume, and `docker compose exec` runs as that user:
    // whoever can exec into the container already holds the host's Docker.
    // Everywhere else the files are root's.
    let docker = crate::platform::Packaging::current() == crate::platform::Packaging::Docker;
    // SAFETY: geteuid has no preconditions and cannot fail.
    if !docker && unsafe { libc::geteuid() } != 0 {
        bail!("Integrations are root's to manage: run this with sudo");
    }
    match command {
        IntegrationCommand::Add {
            name,
            kind,
            url,
            local,
            dry_run,
            token_id,
            snmp_version,
            user,
            auth,
            no_privacy,
            fingerprint,
            system_trust,
        } => {
            if !valid_name(&name) {
                bail!("Name it with a-z, 0-9 and -, at most 32, starting with a letter or digit");
            }
            let kind = match kind.as_str() {
                "snmp" => Kind::Snmp,
                "opnsense" => Kind::Opnsense,
                "redfish" => Kind::Redfish,
                "synology" => Kind::Synology,
                _ => Kind::Proxmox,
            };
            if local {
                if kind != Kind::Proxmox {
                    bail!("--local is for Proxmox VE, on the node itself");
                }
                return add_local(name, dry_run, collector);
            }
            let url = url.context("--url: the address is needed")?;
            let access = match kind {
                Kind::Snmp | Kind::Synology => {
                    snmp_access(&url, snmp_version.as_deref(), user, &auth, no_privacy)?
                }
                // A controller's account is a user and a password.
                Kind::Redfish => https_access(
                    kind,
                    &url,
                    user.as_deref(),
                    fingerprint.as_deref(),
                    system_trust,
                )?,
                _ => https_access(
                    kind,
                    &url,
                    token_id.as_deref(),
                    fingerprint.as_deref(),
                    system_trust,
                )?,
            };
            add(Integration { name, kind, access }, collector)
        }
        IntegrationCommand::List => list(),
        IntegrationCommand::Test { name } => test(&name),
        IntegrationCommand::Remove { name } => remove(&name),
    }
}

/// Proxmox, OPNsense or a management controller: the URL checked, the
/// certificate pinned, the secret read.
fn https_access(
    kind: Kind,
    url: &str,
    token_id: Option<&str>,
    fingerprint: Option<&str>,
    system_trust: bool,
) -> Result<Access> {
    let url = url.trim_end_matches('/');
    if !valid_url(url) {
        bail!("--url: expected https://host[:port], nothing after the port");
    }
    let token_id = token_id.context(match kind {
        Kind::Opnsense => "--key: the API key is needed",
        Kind::Redfish => "--user: the controller's user is needed",
        _ => "--token-id: the token's id is needed",
    })?;
    check_id(kind, token_id)?;
    let fingerprint = match (fingerprint, system_trust) {
        (Some(text), _) => Some(
            pinning::parse(text)
                .context("--fingerprint: expected the SHA-256 fingerprint in hex")?,
        ),
        (None, true) => None,
        (None, false) => Some(trust_presented(url)?),
    };
    let token_secret = read_secret(match kind {
        Kind::Opnsense => "API secret: ",
        Kind::Redfish => "Password: ",
        _ => "Token secret: ",
    })?;
    Ok(Access::Https {
        url: url.to_string(),
        token_id: token_id.to_string(),
        token_secret,
        fingerprint,
    })
}

/// SNMP: the address checked, the community or the v3 passwords read.
fn snmp_access(
    url: &str,
    version: Option<&str>,
    user: Option<String>,
    auth: &str,
    no_privacy: bool,
) -> Result<Access> {
    let (host, port) =
        parse_snmp_url(url.trim_end_matches('/')).context("--url: expected snmp://host[:port]")?;
    let security = match version.context("--snmp-version: 2c or 3")? {
        "2c" => snmp::Security::V2c {
            community: read_secret("Community: ")?,
        },
        _ => {
            let user = user
                .filter(|u| !u.is_empty() && !u.chars().any(char::is_control))
                .context("--user: the SNMPv3 user is needed")?;
            let password = |prompt: &str| -> Result<String> {
                let p = read_secret(prompt)?;
                if p.len() < 8 {
                    bail!("An SNMPv3 password is at least 8 characters");
                }
                Ok(p)
            };
            snmp::Security::V3 {
                user,
                auth: snmp::usm::AuthProtocol::parse(auth).context("--auth: sha256 or sha")?,
                auth_password: password("Authentication password: ")?,
                priv_password: if no_privacy {
                    None
                } else {
                    Some(password("Privacy password: ")?)
                },
            }
        }
    };
    Ok(Access::Snmp {
        host,
        port,
        security,
    })
}

/// On a Proxmox VE node: the user and token made here, the node's own
/// certificate pinned, then tested and saved as any other.
fn add_local(name: String, dry_run: bool, collector: CollectorSetting) -> Result<()> {
    let pveum = proxmox_local::Installed::find()
        .context("Proxmox VE is not on this host: pveum was not found. From another host, pass --url and --token-id")?;
    let node = proxmox_local::node_name()?;
    if dry_run {
        println!("On node {node}, this would run:");
        for line in proxmox_local::plan(&node) {
            println!("  {line}");
        }
        println!(
            "then read {} with that token and save it to {DIR}/{name}.conf. Nothing was run.",
            proxmox_local::URL
        );
        return Ok(());
    }
    // Over the loopback, to the node this runs on: the certificate it
    // presents is its own, with no network in between to stand in for it.
    let fingerprint = https::presented_fingerprint(&format!("{}/", proxmox_local::URL))
        .with_context(|| {
            format!(
                "The node's API did not answer at {}: is pveproxy running? Nothing was made.",
                proxmox_local::URL
            )
        })?;
    let token_secret = proxmox_local::create(&pveum, &node)?;
    let integration = Integration {
        name,
        kind: Kind::Proxmox,
        access: Access::Https {
            url: proxmox_local::URL.to_string(),
            token_id: proxmox_local::token_id(&node),
            token_secret,
            fingerprint: Some(fingerprint),
        },
    };
    let saved = add(integration, collector);
    if saved.is_err() {
        // Not saved, so nothing would ever use the token: it goes again.
        if let Err(e) = proxmox_local::delete(&pveum, &proxmox_local::token_name(&node)) {
            eprintln!("Could not remove the token again: {e:#}");
        }
    }
    saved
}

fn add(integration: Integration, collector: CollectorSetting) -> Result<()> {
    let (name, kind) = (integration.name.as_str(), integration.kind);
    // Kept only once it reads: a typo is found here, not in the console.
    // No device names: whether the workspace takes them is the platform's.
    let state = read_one(&integration, false);
    if let Some(failure) = state.error {
        bail!("{name}: {}. Nothing was saved.", failure.explain(kind));
    }
    crate::install::write_integration_file(Path::new(DIR), name, &integration.to_file())?;
    if let Some(line) = summary_of(&state) {
        println!("{name}: {line}");
    }
    warn_rights(&integration);
    let packaging = crate::platform::Packaging::current();
    println!(
        "Saved to {DIR}/{name}.conf ({}).",
        match packaging {
            crate::platform::Packaging::Docker => "the agent's user only",
            crate::platform::Packaging::Freebsd => "root and the agent's user only",
            crate::platform::Packaging::Systemd => "root and the agent's service account only",
        }
    );
    // The file is what makes the host a collector (`CollectorSetting`): the
    // running agent says so on its next heartbeat and reads it within five
    // minutes. Only root's explicit `false` stands in the way.
    if collector != CollectorSetting::Off {
        println!("The agent reads it within five minutes.");
        return Ok(());
    }
    match packaging {
        // The container's environment is its settings: nothing to write.
        crate::platform::Packaging::Docker => {
            println!("This container has CONNLOG_COLLECTOR=false: take it out of the container's environment to read it.");
            Ok(())
        }
        crate::platform::Packaging::Freebsd => {
            println!(
                "This host has CONNLOG_COLLECTOR=false: take it out of {} and run `service connlog_agent restart` to read it.",
                crate::install::freebsd::CONF
            );
            Ok(())
        }
        // Root added it here, on a host they had turned off: that is
        // asking for it to be read, as `integration add` always did.
        crate::platform::Packaging::Systemd => crate::install::set_collector(true),
    }
}

/// Proxmox's token id is `user@realm!tokenname`; OPNsense's key is one word.
fn check_id(kind: Kind, id: &str) -> Result<()> {
    let one_word = !id.is_empty() && !id.chars().any(|c| c.is_control() || c.is_whitespace());
    match kind {
        Kind::Proxmox if !(one_word && id.contains('!') && id.contains('@')) => {
            bail!("--token-id: expected user@realm!tokenname")
        }
        Kind::Opnsense if !one_word => bail!("--key: expected the API key, one word"),
        Kind::Redfish if !one_word => bail!("--user: expected the controller's user, one word"),
        _ => Ok(()),
    }
}

/// Shows the certificate the device presents and asks before trusting it.
fn trust_presented(url: &str) -> Result<pinning::Fingerprint> {
    let presented = https::presented_fingerprint(&format!("{url}/"))
        .context("Could not reach the device to read its certificate")?;
    println!(
        "Its certificate has the SHA-256 fingerprint\n  {}\nCheck it on the device (Proxmox: the node → System → Certificates; OPNsense: System → Trust → Certificates; iDRAC: iDRAC Settings → Services → Web Server; iLO: Security → SSL Certificate) before trusting it.",
        pinning::format(&presented)
    );
    if !std::io::stdin().is_terminal() {
        bail!("Pass it as --fingerprint once checked, or --system-trust for a certificate a public authority signed");
    }
    let yes = dialoguer::Confirm::new()
        .with_prompt("Trust this certificate for this integration?")
        .default(false)
        .interact()?;
    if !yes {
        bail!("Not trusted; nothing was saved");
    }
    Ok(presented)
}

fn summary_of(state: &State) -> Option<String> {
    state
        .proxmox
        .as_ref()
        .map(summary)
        .or_else(|| state.opnsense.as_ref().map(firewall_summary))
        .or_else(|| state.switch.as_ref().map(switch_summary))
        .or_else(|| state.redfish.as_ref().map(controller_summary))
        .or_else(|| state.synology.as_ref().map(nas_summary))
}

/// "nas-1: DS920+, DSM 7.2-64570 Update 3, 2 drives, 1 volume, 9 parts (2 not OK), an update is waiting".
fn nas_summary(report: &synology::Report) -> String {
    let count = |kind: &str| report.components.iter().filter(|c| c.kind == kind).count();
    let unhealthy = report
        .components
        .iter()
        .filter(|c| c.health != crate::features::bmc::Health::Ok || c.failure_predicted)
        .count();
    let mut line = report
        .name
        .as_deref()
        .map(|n| format!("{n}: "))
        .unwrap_or_default();
    line.push_str(report.model.as_deref().unwrap_or("Synology NAS"));
    if let Some(version) = &report.dsm_version {
        line.push_str(&format!(", {version}"));
    }
    line.push_str(&format!(
        ", {}, {}, {}",
        plural(count("drive"), "drive", "drives"),
        plural(count("volume"), "volume", "volumes"),
        plural(report.components.len(), "part", "parts"),
    ));
    if unhealthy > 0 {
        line.push_str(&format!(" ({unhealthy} not OK)"));
    }
    if report.update_available == Some(true) {
        line.push_str(", a DSM update is waiting");
    }
    line
}

/// "PowerEdge R650, on, 14 parts (1 not OK), controller 14G Monolithic 7.00.00.171".
fn controller_summary(report: &redfish::Report) -> String {
    let system = report.systems.first();
    let mut line = system
        .and_then(|s| s.model.clone())
        .unwrap_or_else(|| "A computer".into());
    if let Some(power) = system.and_then(|s| s.power_state) {
        line.push_str(&format!(", {power}"));
    }
    if report.systems.len() > 1 {
        line.push_str(&format!(" (and {} more)", report.systems.len() - 1));
    }
    let unhealthy = report
        .components
        .iter()
        .filter(|c| c.health != crate::features::bmc::Health::Ok || c.failure_predicted)
        .count();
    line.push_str(&format!(
        ", {}",
        plural(report.components.len(), "part", "parts")
    ));
    if unhealthy > 0 {
        line.push_str(&format!(" ({unhealthy} not OK)"));
    }
    if let Some(controller) = &report.controller {
        let words: Vec<&str> = [&controller.model, &controller.firmware]
            .into_iter()
            .flatten()
            .map(String::as_str)
            .collect();
        if !words.is_empty() {
            line.push_str(&format!(", controller {}", words.join(" ")));
        }
    }
    if system.is_some_and(|s| s.ids.is_empty()) {
        line.push_str(
            "; it does not say which machine it is, so ConnLog cannot link it to a server",
        );
    }
    line
}

/// "sw-core: 48 ports (31 up), 6 VLANs, 2 LLDP neighbours, 214 MAC addresses".
fn switch_summary(report: &switch::Report) -> String {
    let up = report.ports.iter().filter(|p| p.up).count();
    format!(
        "{}{} ({up} up), {}, {}, {}",
        report
            .name
            .as_deref()
            .map(|n| format!("{n}: "))
            .unwrap_or_default(),
        plural(report.ports.len(), "port", "ports"),
        plural(report.vlans.len(), "VLAN", "VLANs"),
        plural(report.neighbours.len(), "LLDP neighbour", "LLDP neighbours"),
        plural(report.macs.len(), "MAC address", "MAC addresses"),
    )
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// "4 interfaces (2 VLANs), 2 gateways (1 down), 37 leases".
fn firewall_summary(report: &opnsense::Report) -> String {
    let vlans = report
        .interfaces
        .iter()
        .filter(|i| i.vlan.is_some())
        .count();
    let down = report
        .gateways
        .iter()
        .filter(|g| g.state == opnsense::GatewayState::Down)
        .count();
    let mut line = plural(report.interfaces.len(), "interface", "interfaces");
    if vlans > 0 {
        line.push_str(&format!(" ({})", plural(vlans, "VLAN", "VLANs")));
    }
    line.push_str(&format!(
        ", {}",
        plural(report.gateways.len(), "gateway", "gateways")
    ));
    if down > 0 {
        line.push_str(&format!(" ({down} down)"));
    }
    match &report.leases {
        Some(leases) => line.push_str(&format!(", {}", plural(leases.len(), "lease", "leases"))),
        None => line.push_str(", no DHCP leases readable"),
    }
    line
}

fn summary(report: &proxmox::Report) -> String {
    let guests = report.guests.len();
    format!(
        "{}{} {}, {} {}, {} bridge{}",
        report
            .cluster
            .as_deref()
            .map(|c| format!("cluster {c}, "))
            .unwrap_or_default(),
        report.nodes.len(),
        if report.nodes.len() == 1 {
            "node"
        } else {
            "nodes"
        },
        guests,
        if guests == 1 { "guest" } else { "guests" },
        report.bridges.len(),
        if report.bridges.len() == 1 { "" } else { "s" },
    ) + &unreadable(report)
}

/// What the token's role could not read, so `integration test` says so
/// where it is set up: a role short of `PVEAuditor` reads the guests all the
/// same.
fn unreadable(report: &proxmox::Report) -> String {
    let backups = &report.backups;
    let missing: Vec<&str> = [
        (report.storages.is_none(), "storage"),
        (report.zfs.is_none(), "ZFS pools"),
        (
            backups.uncovered.is_none() && backups.failures.is_none() && backups.latest.is_none(),
            "backups",
        ),
    ]
    .into_iter()
    .filter_map(|(gone, what)| gone.then_some(what))
    .collect();
    if missing.is_empty() {
        String::new()
    } else {
        format!(
            "; could not read its {} (give the token PVEAuditor on /)",
            missing.join(", ")
        )
    }
}

fn list() -> Result<()> {
    let integrations = load_all(Path::new(DIR));
    if integrations.is_empty() {
        println!("No integration on this host. Add one with `sudo connlog-agent integration add`.");
    }
    for i in integrations {
        println!("{}  {}  {}", i.name, i.kind.word(), i.access.describe());
    }
    Ok(())
}

fn test(name: &str) -> Result<()> {
    let integration = load_all(Path::new(DIR))
        .into_iter()
        .find(|i| i.name == name)
        .with_context(|| format!("No integration named {name}"))?;
    let state = read_one(&integration, false);
    if let Some(failure) = state.error {
        bail!("{name}: {}", failure.explain(integration.kind));
    }
    println!(
        "{name}: {}",
        summary_of(&state).unwrap_or_else(|| "read".into())
    );
    warn_rights(&integration);
    Ok(())
}

/// A controller's account that can do more than read is said where it is
/// set up and tested; it is kept all the same, since the agent only reads.
fn warn_rights(integration: &Integration) {
    let Access::Https {
        url,
        token_id: user,
        token_secret: password,
        fingerprint,
    } = &integration.access
    else {
        return;
    };
    if integration.kind != Kind::Redfish {
        return;
    }
    let Ok(api) = redfish::HttpApi::new(url, user, password, *fingerprint) else {
        return;
    };
    let rights = redfish::rights(&api, user);
    match crate::features::bmc::rights_warning(user, &rights) {
        Some(line) => eprintln!("Warning: {line}"),
        None => println!("{}: the account {user} is read-only", integration.name),
    }
}

fn remove(name: &str) -> Result<()> {
    if !valid_name(name) {
        bail!("No integration named {name}");
    }
    let path = Path::new(DIR).join(format!("{name}.conf"));
    // Read before the file goes: a token `--local` made is taken away with it.
    let token = load_all(Path::new(DIR))
        .into_iter()
        .find(|i| i.name == name)
        .and_then(|i| match i.access {
            Access::Https { url, token_id, .. } if url == proxmox_local::URL => {
                proxmox_local::made_here(&token_id).map(str::to_string)
            }
            _ => None,
        });
    std::fs::remove_file(&path).with_context(|| format!("No integration named {name}"))?;
    if let (Some(token), Some(pveum)) = (token, proxmox_local::Installed::find()) {
        if let Err(e) = proxmox_local::delete(&pveum, &token) {
            eprintln!(
                "Could not remove its Proxmox token ({e:#}). Remove {}!{token} under Datacenter → Permissions → API Tokens.",
                proxmox_local::USER
            );
        }
    }
    println!("Removed {name}. ConnLog forgets what it read on the collector's next report.");
    Ok(())
}

/// One line from standard input; with a terminal, typed without echo.
fn read_secret(prompt: &str) -> Result<String> {
    let stdin = std::io::stdin();
    let terminal = stdin.is_terminal();
    if terminal {
        print!("{prompt}");
        std::io::stdout().flush().ok();
    }
    let _echo = terminal.then(EchoOff::new).flatten();
    let mut line = String::new();
    stdin.lock().read_line(&mut line)?;
    if terminal {
        println!();
    }
    let secret = line.trim().to_string();
    if secret.is_empty() || secret.chars().any(char::is_control) {
        bail!("The secret is one line, and not empty");
    }
    Ok(secret)
}

/// The terminal's echo off for as long as it lives.
struct EchoOff(libc::termios);

impl EchoOff {
    fn new() -> Option<Self> {
        // SAFETY: tcgetattr and tcsetattr on stdin with a zeroed, then
        // filled, termios; failure leaves echo as it was.
        unsafe {
            let mut saved: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(libc::STDIN_FILENO, &mut saved) != 0 {
                return None;
            }
            let mut quiet = saved;
            quiet.c_lflag &= !libc::ECHO;
            if libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &quiet) != 0 {
                return None;
            }
            Some(Self(saved))
        }
    }
}

impl Drop for EchoOff {
    fn drop(&mut self) {
        // SAFETY: restores the attributes read in `new`.
        unsafe {
            libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sums_up_what_it_read() {
        let report = proxmox::Report {
            cluster: Some("lab".into()),
            nodes: vec![
                proxmox::Node {
                    name: "a".into(),
                    online: true,
                    address: None,
                    resources: None,
                };
                2
            ],
            bridges: vec![],
            guests: vec![],
            storages: None,
            zfs: None,
            backups: Default::default(),
        };
        assert_eq!(
            summary(&report),
            "cluster lab, 2 nodes, 0 guests, 0 bridges; could not read its storage, ZFS pools, backups (give the token PVEAuditor on /)"
        );
        let report = proxmox::Report {
            storages: Some(vec![]),
            zfs: Some(vec![]),
            backups: crate::features::integrations::proxmox_storage::Backups {
                uncovered: Some(vec![]),
                latest: None,
                failures: None,
            },
            ..report
        };
        assert_eq!(
            summary(&report),
            "cluster lab, 2 nodes, 0 guests, 0 bridges"
        );
    }

    #[test]
    fn sums_up_a_firewall() {
        let interface = opnsense::Interface {
            name: "opt1".into(),
            description: "IoT".into(),
            device: None,
            up: true,
            cidrs: vec![],
            vlan: Some(20),
        };
        let gateway = opnsense::Gateway {
            name: "WAN".into(),
            address: None,
            state: opnsense::GatewayState::Down,
            rtt_ms: None,
            loss_pct: None,
        };
        let report = opnsense::Report {
            interfaces: vec![interface.clone(), interface],
            gateways: vec![gateway],
            leases: None,
        };
        assert_eq!(
            firewall_summary(&report),
            "2 interfaces (2 VLANs), 1 gateway (1 down), no DHCP leases readable"
        );
    }

    #[test]
    fn checks_the_id_for_its_kind() {
        assert!(check_id(Kind::Proxmox, "connlog@pve!collector").is_ok());
        assert!(check_id(Kind::Proxmox, "w86XNZob").is_err());
        assert!(check_id(Kind::Opnsense, "w86XNZob").is_ok());
        assert!(check_id(Kind::Opnsense, "two words").is_err());
        assert!(check_id(Kind::Redfish, "connlog").is_ok());
        assert!(check_id(Kind::Redfish, "").is_err());
    }
}
