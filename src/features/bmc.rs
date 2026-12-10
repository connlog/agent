//! BMC hardware-health poller (Dell iDRAC, HPE iLO, OpenBMC — anything Redfish).
//!
//! Polls the machine's out-of-band management controller over its Redfish
//! REST API and reports hardware health to the platform, which alerts on
//! transitions (e.g. a drive going CRITICAL or predicting failure):
//!   - Overall system health (rolls up CPU + RAM summaries)
//!   - Storage: physical drives, RAID volumes, storage controllers
//!   - Chassis Thermal: fans and health-tracked temperature sensors
//!   - Chassis Power: power supplies
//!
//! Storage is optional in Redfish: OpenBMC and no-RAID hosts expose little or
//! no storage but still report system health, fans and PSUs, so those are what
//! make the poller useful across every vendor rather than Dell/HPE RAID only.
//!
//! Opt-in and fully isolated from the heartbeat loop:
//!   - Enabled only when `CONNLOG_BMC_ENDPOINT`, `CONNLOG_BMC_USERNAME`, and
//!     `CONNLOG_BMC_PASSWORD` are all set (normally via
//!     `/etc/connlog/agent.conf`, the systemd EnvironmentFile).
//!   - Runs on its own thread with its own HTTP clients; a slow or dead BMC
//!     can never delay a heartbeat.
//!   - BMC credentials are sent only to the BMC itself (HTTP basic auth) and
//!     are never logged and never forwarded to the platform.
//!
//! Configuration (CLI flag > env var / agent.conf > default). The installer
//! (`connlog-agent install --bmc-endpoint … --bmc-username … --bmc-password …`)
//! persists these into `/etc/connlog/agent.conf` for the systemd service:
//!   --bmc-endpoint       CONNLOG_BMC_ENDPOINT            https://10.0.0.120 (the BMC IP, not the OS)
//!   --bmc-username       CONNLOG_BMC_USERNAME            read-only BMC account recommended
//!   --bmc-password       CONNLOG_BMC_PASSWORD            prefer env/agent.conf over the CLI flag
//!   --bmc-poll-interval  CONNLOG_BMC_POLL_INTERVAL_SECS  default 300, clamped to 60..=3600
//!   --bmc-insecure-tls   CONNLOG_BMC_INSECURE_TLS        accept the BMC's self-signed cert
//!                                                        (common on iDRAC/iLO)

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use log::{info, warn};
use serde::Serialize;
use serde_json::Value;

/// Per-request timeout against the BMC. BMCs are slow embedded systems —
/// this is deliberately looser than the platform heartbeat timeout, and it
/// only ever blocks the dedicated poller thread.
const BMC_REQUEST_TIMEOUT_SECS: u64 = 20;
const BMC_CONNECT_TIMEOUT_SECS: u64 = 10;

/// Timeout for the report POST to the platform.
const REPORT_TIMEOUT_SECS: u64 = 15;

/// Upper bounds so a huge (or lying) Redfish tree cannot run away.
const MAX_COMPONENTS: usize = 256;
const MAX_BMC_REQUESTS: usize = 200;

/// Largest Redfish document the poller will read. Real ones are a few KB.
const MAX_BMC_BODY_BYTES: u64 = 4 * 1024 * 1024;

/// Delay before the first poll so the initial heartbeat registers the agent
/// before any hardware report arrives.
const INITIAL_POLL_DELAY_SECS: u64 = 15;

const DEFAULT_POLL_INTERVAL_SECS: u64 = 300;
const MIN_POLL_INTERVAL_SECS: u64 = 60;
const MAX_POLL_INTERVAL_SECS: u64 = 3600;

// ── Configuration ───────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct BmcConfig {
    pub endpoint: String,
    pub username: String,
    pub password: String,
    pub poll_interval_secs: u64,
    pub insecure_tls: bool,
}

impl BmcConfig {
    /// Build from the resolved CLI/env `Config`. clap has already folded the
    /// `--bmc-*` flags over the `CONNLOG_BMC_*` env vars (which arrive from the
    /// systemd EnvironmentFile `/etc/connlog/agent.conf`), so reading the
    /// config fields here composes CLI > env > agent.conf with no extra merge
    /// logic. Delegates to `from_lookup` so the non-empty/clamp/trim rules
    /// stay in one tested place.
    pub fn from_config(cfg: &crate::config::Config) -> Option<Self> {
        Self::from_lookup(|key| match key {
            "CONNLOG_BMC_ENDPOINT" => cfg.bmc_endpoint.clone(),
            "CONNLOG_BMC_USERNAME" => cfg.bmc_username.clone(),
            "CONNLOG_BMC_PASSWORD" => cfg.bmc_password.clone(),
            "CONNLOG_BMC_POLL_INTERVAL_SECS" => cfg.bmc_poll_interval_secs.map(|v| v.to_string()),
            "CONNLOG_BMC_INSECURE_TLS" => Some(cfg.bmc_insecure_tls.to_string()),
            _ => None,
        })
    }

    /// Testable core: all three of endpoint/username/password must be present
    /// and non-empty, everything else has defaults.
    fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Option<Self> {
        let non_empty = |key: &str| {
            get(key)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };

        let endpoint = non_empty("CONNLOG_BMC_ENDPOINT")?;
        let username = non_empty("CONNLOG_BMC_USERNAME")?;
        let password = non_empty("CONNLOG_BMC_PASSWORD")?;

        let poll_interval_secs = non_empty("CONNLOG_BMC_POLL_INTERVAL_SECS")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(DEFAULT_POLL_INTERVAL_SECS)
            .clamp(MIN_POLL_INTERVAL_SECS, MAX_POLL_INTERVAL_SECS);

        let insecure_tls = non_empty("CONNLOG_BMC_INSECURE_TLS")
            .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
            .unwrap_or(false);

        Some(Self {
            endpoint: endpoint.trim_end_matches('/').to_string(),
            username,
            password,
            poll_interval_secs,
            insecure_tls,
        })
    }
}

// ── Component model + platform wire format ──────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Health {
    #[serde(rename = "OK")]
    Ok,
    #[serde(rename = "WARNING")]
    Warning,
    #[serde(rename = "CRITICAL")]
    Critical,
    #[serde(rename = "UNKNOWN")]
    Unknown,
}

impl Health {
    fn from_redfish(value: Option<&str>) -> Self {
        match value {
            Some(v) if v.eq_ignore_ascii_case("ok") => Health::Ok,
            Some(v) if v.eq_ignore_ascii_case("warning") => Health::Warning,
            Some(v) if v.eq_ignore_ascii_case("critical") => Health::Critical,
            _ => Health::Unknown,
        }
    }
}

/// One hardware component in the platform wire format
/// (`POST /api/agents/hardware-health`, snake_case).
#[derive(Debug, Clone, Serialize)]
pub struct HardwareComponent {
    pub component_type: &'static str,
    pub component_key: String,
    pub name: String,
    pub health: Health,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    pub failure_predicted: bool,
    pub attributes: serde_json::Map<String, Value>,
}

#[derive(Debug, Serialize)]
pub struct HardwareHealthReport {
    pub source: &'static str,
    pub collected_at_unix_ms: u64,
    pub components: Vec<HardwareComponent>,
}

// ── Redfish document extraction (pure, unit-tested) ─────────────

fn str_field(doc: &Value, key: &str) -> Option<String> {
    doc.get(key).and_then(|v| v.as_str()).map(|s| s.to_string())
}

fn status_health(doc: &Value) -> Health {
    Health::from_redfish(doc.pointer("/Status/Health").and_then(|v| v.as_str()))
}

fn status_state(doc: &Value) -> Option<String> {
    doc.pointer("/Status/State")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
}

fn is_absent(doc: &Value) -> bool {
    status_state(doc).is_some_and(|s| s.eq_ignore_ascii_case("absent"))
}

fn odata_ref(value: Option<&Value>) -> Option<String> {
    value
        .and_then(|v| v.get("@odata.id"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
}

fn member_refs(collection: &Value) -> Vec<String> {
    collection
        .get("Members")
        .and_then(|m| m.as_array())
        .map(|members| members.iter().filter_map(|m| odata_ref(Some(m))).collect())
        .unwrap_or_default()
}

/// Stable component key: Redfish `Id`, falling back to the resource path.
fn component_key(doc: &Value) -> Option<String> {
    str_field(doc, "Id").or_else(|| str_field(doc, "@odata.id"))
}

fn insert_attr(attrs: &mut serde_json::Map<String, Value>, key: &str, value: Option<Value>) {
    if let Some(v) = value {
        if !v.is_null() {
            attrs.insert(key.to_string(), v);
        }
    }
}

/// Physical drive → component. `None` for absent bays or undecodable docs.
pub(crate) fn drive_component(doc: &Value, include_identifiers: bool) -> Option<HardwareComponent> {
    if is_absent(doc) {
        return None;
    }
    let key = component_key(doc)?;
    let name = str_field(doc, "Name").unwrap_or_else(|| key.clone());
    let failure_predicted = doc
        .get("FailurePredicted")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let mut attributes = serde_json::Map::new();
    insert_attr(&mut attributes, "model", doc.get("Model").cloned());
    // A drive serial number identifies a physical machine more precisely
    // than a hostname does, and the hostname is opt-in.
    if include_identifiers {
        insert_attr(
            &mut attributes,
            "serial_number",
            doc.get("SerialNumber").cloned(),
        );
    }
    insert_attr(&mut attributes, "media_type", doc.get("MediaType").cloned());
    insert_attr(
        &mut attributes,
        "capacity_bytes",
        doc.get("CapacityBytes").cloned(),
    );
    insert_attr(
        &mut attributes,
        "media_life_left_percent",
        doc.get("PredictedMediaLifeLeftPercent").cloned(),
    );

    Some(HardwareComponent {
        component_type: "drive",
        component_key: key,
        name,
        health: status_health(doc),
        state: status_state(doc),
        failure_predicted,
        attributes,
    })
}

/// RAID / logical volume → component.
pub(crate) fn volume_component(doc: &Value) -> Option<HardwareComponent> {
    if is_absent(doc) {
        return None;
    }
    let key = component_key(doc)?;
    let name = str_field(doc, "Name").unwrap_or_else(|| key.clone());

    let mut attributes = serde_json::Map::new();
    insert_attr(&mut attributes, "raid_type", doc.get("RAIDType").cloned());
    insert_attr(
        &mut attributes,
        "capacity_bytes",
        doc.get("CapacityBytes").cloned(),
    );

    Some(HardwareComponent {
        component_type: "volume",
        component_key: key,
        name,
        health: status_health(doc),
        state: status_state(doc),
        failure_predicted: false,
        attributes,
    })
}

/// Storage controllers are embedded in the storage subsystem document
/// (`StorageControllers` array) rather than linked resources.
pub(crate) fn controller_components(storage_doc: &Value) -> Vec<HardwareComponent> {
    let Some(controllers) = storage_doc
        .get("StorageControllers")
        .and_then(|v| v.as_array())
    else {
        return Vec::new();
    };
    let storage_key = component_key(storage_doc).unwrap_or_else(|| "storage".to_string());

    controllers
        .iter()
        .filter(|doc| !is_absent(doc))
        .map(|doc| {
            let member = str_field(doc, "MemberId")
                .or_else(|| str_field(doc, "@odata.id"))
                .unwrap_or_else(|| "0".to_string());
            let name = str_field(doc, "Name")
                .or_else(|| str_field(doc, "Model"))
                .unwrap_or_else(|| format!("Controller {member}"));

            let mut attributes = serde_json::Map::new();
            insert_attr(&mut attributes, "model", doc.get("Model").cloned());
            insert_attr(
                &mut attributes,
                "firmware_version",
                doc.get("FirmwareVersion").cloned(),
            );

            HardwareComponent {
                component_type: "controller",
                component_key: format!("{storage_key}/{member}"),
                name,
                health: status_health(doc),
                state: status_state(doc),
                failure_predicted: false,
                attributes,
            }
        })
        .collect()
}

/// Stable id for an embedded array member (Thermal `Fans`/`Temperatures`,
/// Power `PowerSupplies`). Prefers `MemberId`, then `Name`, then the raw
/// `@odata.id` fragment.
fn embedded_key(doc: &Value) -> String {
    str_field(doc, "MemberId")
        .or_else(|| str_field(doc, "Name"))
        .or_else(|| str_field(doc, "@odata.id"))
        .unwrap_or_else(|| "0".to_string())
}

/// Overall `ComputerSystem` health (CPU + RAM summaries roll up here).
///
/// This is what makes OpenBMC and no-RAID hosts report something useful: they
/// often expose no Redfish `Storage`, but every Redfish system exposes an
/// overall `Status/Health`.
pub(crate) fn system_component(doc: &Value) -> Option<HardwareComponent> {
    let key = component_key(doc)?;
    let name = str_field(doc, "Name").unwrap_or_else(|| format!("System {key}"));

    let mut attributes = serde_json::Map::new();
    insert_attr(
        &mut attributes,
        "manufacturer",
        doc.get("Manufacturer").cloned(),
    );
    insert_attr(&mut attributes, "model", doc.get("Model").cloned());
    insert_attr(
        &mut attributes,
        "power_state",
        doc.get("PowerState").cloned(),
    );
    insert_attr(
        &mut attributes,
        "processor_summary_health",
        doc.pointer("/ProcessorSummary/Status/Health").cloned(),
    );
    insert_attr(
        &mut attributes,
        "memory_summary_health",
        doc.pointer("/MemorySummary/Status/Health").cloned(),
    );

    Some(HardwareComponent {
        component_type: "system",
        component_key: format!("system/{key}"),
        name,
        health: status_health(doc),
        state: status_state(doc),
        failure_predicted: false,
        attributes,
    })
}

/// Fans + Temperatures embedded in a Chassis `Thermal` document (arrays, like
/// storage controllers). `chassis_key` namespaces the component keys.
pub(crate) fn thermal_components(thermal_doc: &Value, chassis_key: &str) -> Vec<HardwareComponent> {
    let mut out = Vec::new();

    if let Some(fans) = thermal_doc.get("Fans").and_then(|v| v.as_array()) {
        for fan in fans.iter().filter(|d| !is_absent(d)) {
            let member = embedded_key(fan);
            let name = str_field(fan, "Name")
                .or_else(|| str_field(fan, "FanName"))
                .unwrap_or_else(|| format!("Fan {member}"));

            let mut attributes = serde_json::Map::new();
            insert_attr(
                &mut attributes,
                "reading",
                fan.get("Reading")
                    .or_else(|| fan.get("ReadingRPM"))
                    .cloned(),
            );
            insert_attr(
                &mut attributes,
                "reading_units",
                fan.get("ReadingUnits").cloned(),
            );

            out.push(HardwareComponent {
                component_type: "fan",
                component_key: format!("{chassis_key}/fan/{member}"),
                name,
                health: status_health(fan),
                state: status_state(fan),
                failure_predicted: false,
                attributes,
            });
        }
    }

    if let Some(temps) = thermal_doc.get("Temperatures").and_then(|v| v.as_array()) {
        for temp in temps.iter().filter(|d| !is_absent(d)) {
            // Only sensors the BMC actually health-tracks — skip bare readings
            // so we don't flood the report with dozens of Unknown temp sensors.
            if temp
                .pointer("/Status/Health")
                .and_then(|v| v.as_str())
                .is_none()
            {
                continue;
            }
            let member = embedded_key(temp);
            let name = str_field(temp, "Name").unwrap_or_else(|| format!("Temperature {member}"));

            let mut attributes = serde_json::Map::new();
            insert_attr(
                &mut attributes,
                "reading_celsius",
                temp.get("ReadingCelsius").cloned(),
            );
            insert_attr(
                &mut attributes,
                "upper_threshold_critical",
                temp.get("UpperThresholdCritical").cloned(),
            );

            out.push(HardwareComponent {
                component_type: "temperature",
                component_key: format!("{chassis_key}/temp/{member}"),
                name,
                health: status_health(temp),
                state: status_state(temp),
                failure_predicted: false,
                attributes,
            });
        }
    }

    out
}

/// Power supplies embedded in a Chassis `Power` document.
pub(crate) fn power_components(power_doc: &Value, chassis_key: &str) -> Vec<HardwareComponent> {
    let Some(supplies) = power_doc.get("PowerSupplies").and_then(|v| v.as_array()) else {
        return Vec::new();
    };

    supplies
        .iter()
        .filter(|d| !is_absent(d))
        .map(|psu| {
            let member = embedded_key(psu);
            let name = str_field(psu, "Name").unwrap_or_else(|| format!("PSU {member}"));

            let mut attributes = serde_json::Map::new();
            insert_attr(&mut attributes, "model", psu.get("Model").cloned());
            insert_attr(
                &mut attributes,
                "line_input_voltage",
                psu.get("LineInputVoltage").cloned(),
            );
            insert_attr(
                &mut attributes,
                "power_output_watts",
                psu.get("LastPowerOutputWatts")
                    .or_else(|| psu.get("PowerOutputWatts"))
                    .cloned(),
            );
            // What it draws from the wall (O.4), beside what it gives.
            insert_attr(
                &mut attributes,
                "power_input_watts",
                psu.get("PowerInputWatts").cloned(),
            );

            HardwareComponent {
                component_type: "psu",
                component_key: format!("{chassis_key}/psu/{member}"),
                name,
                health: status_health(psu),
                state: status_state(psu),
                failure_predicted: false,
                attributes,
            }
        })
        .collect()
}

/// What a chassis draws, from its `Power` document's first `PowerControl`
/// (`PowerConsumedWatts`, O.4): the figure iDRAC and iLO show as the
/// server's power use. Only a number counts.
pub(crate) fn consumed_watts(power_doc: &Value) -> Option<Value> {
    let watts = power_doc
        .pointer("/PowerControl/0/PowerConsumedWatts")?
        .as_f64()?;
    (watts.is_finite() && watts >= 0.0).then(|| Value::from(watts))
}

/// The one computer's draw, as its `system` part's `power_consumed_watts`.
/// Only where the controller manages exactly one computer: a blade
/// enclosure's draw is not any one blade's.
fn attach_consumed_watts(components: &mut [HardwareComponent], watts: Option<Value>) {
    let Some(watts) = watts else { return };
    let mut systems = components
        .iter_mut()
        .filter(|c| c.component_type == "system");
    if let (Some(only), None) = (systems.next(), systems.next()) {
        only.attributes
            .insert("power_consumed_watts".to_string(), watts);
    }
}

// ── Redfish HTTP client + tree walk ─────────────────────────────

struct RedfishClient {
    http: reqwest::blocking::Client,
    config: BmcConfig,
    /// The configured endpoint, parsed once; every resource path is resolved
    /// against it and must stay on the same origin.
    base: reqwest::Url,
    /// Whether identifying attributes (drive serial numbers) are reported.
    /// Follows the hostname opt-in: identity leaves the host only when asked.
    include_identifiers: bool,
}

/// Resolve a Redfish `@odata.id` against the controller's address.
///
/// The paths come out of documents the controller sent, so they are data,
/// not configuration. A path that resolves anywhere but the configured
/// origin is refused: the request would carry the controller's credentials.
pub(crate) fn resolve_on(base: &reqwest::Url, path: &str) -> Option<reqwest::Url> {
    if !path.starts_with('/') || path.starts_with("//") {
        return None;
    }
    let url = base.join(path).ok()?;
    let same_origin = url.scheme() == base.scheme()
        && url.host_str() == base.host_str()
        && url.port_or_known_default() == base.port_or_known_default();
    same_origin.then_some(url)
}

impl RedfishClient {
    fn new(config: BmcConfig, include_identifiers: bool) -> Result<Self> {
        let base = reqwest::Url::parse(&config.endpoint)
            .with_context(|| format!("BMC endpoint is not a valid URL: {}", config.endpoint))?;
        if !matches!(base.scheme(), "http" | "https") || base.host_str().is_none() {
            anyhow::bail!(
                "BMC endpoint must be an http(s) URL with a host: {}",
                config.endpoint
            );
        }
        let http = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(BMC_REQUEST_TIMEOUT_SECS))
            .connect_timeout(Duration::from_secs(BMC_CONNECT_TIMEOUT_SECS))
            // iDRAC/iLO ship self-signed certs; opt-in only, and the BMC
            // endpoint is operator-configured, so the blast radius is the
            // BMC credentials the operator already chose to use here.
            .danger_accept_invalid_certs(config.insecure_tls)
            .redirect(reqwest::redirect::Policy::none())
            // The BMC is on the operator's own network: never through the
            // proxy HTTPS_PROXY names for ConnLog traffic, which may not reach
            // it and has no business seeing where the BMC is (as for the
            // collector's integrations and checks).
            .no_proxy()
            .user_agent(concat!("connlog-agent/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("Failed to create BMC HTTP client")?;
        Ok(Self {
            http,
            config,
            base,
            include_identifiers,
        })
    }

    /// Resolve a Redfish `@odata.id` against the configured endpoint.
    fn resource_url(&self, path: &str) -> Result<reqwest::Url> {
        resolve_on(&self.base, path)
            .ok_or_else(|| anyhow!("BMC resource path left the configured endpoint: {path}"))
    }

    fn get_json(&self, path: &str) -> Result<Value> {
        let url = self.resource_url(path)?;
        let response = self
            .http
            .get(url)
            .basic_auth(&self.config.username, Some(&self.config.password))
            .header("Accept", "application/json")
            .send()
            .with_context(|| format!("BMC request failed: {path}"))?;
        if !response.status().is_success() {
            return Err(anyhow!(
                "BMC returned HTTP {} for {path}",
                response.status()
            ));
        }
        // Bounded read: a Redfish document is kilobytes, and the BMC is on
        // the same LAN as the host, so a body that keeps coming is a fault
        // to refuse rather than buffer.
        let mut body = Vec::new();
        let mut limited = std::io::Read::take(response, MAX_BMC_BODY_BYTES + 1);
        std::io::Read::read_to_end(&mut limited, &mut body)
            .with_context(|| format!("BMC response could not be read for {path}"))?;
        if body.len() as u64 > MAX_BMC_BODY_BYTES {
            anyhow::bail!("BMC response for {path} exceeded {MAX_BMC_BODY_BYTES} bytes");
        }
        serde_json::from_slice(&body).with_context(|| format!("BMC returned non-JSON for {path}"))
    }

    fn collect_components(&self) -> Result<Vec<HardwareComponent>> {
        let mut fetch = |path: &str| self.get_json(path);
        walk(&mut fetch, self.include_identifiers, false).map(|w| w.components)
    }

    fn rights(&self) -> Rights {
        let mut fetch = |path: &str| self.get_json(path);
        account_rights(&mut fetch, &self.config.username)
    }
}

// ── The Redfish walk, shared with the collector's integration ──────

/// The computer a controller manages, as `ComputerSystem` describes it.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct SystemInfo {
    pub key: String,
    /// `features::system_id`'s hashes of its UUID and serial number.
    pub ids: Vec<String>,
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    /// `on`, `off`, `powering-on`, `powering-off`, `paused`.
    pub power_state: Option<&'static str>,
    pub health: Health,
}

/// The controller itself, from its first `Managers` entry.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ControllerInfo {
    pub model: Option<String>,
    pub firmware: Option<String>,
}

/// What one walk of a controller found.
#[derive(Debug, Default)]
pub(crate) struct Walk {
    pub controller: Option<ControllerInfo>,
    pub systems: Vec<SystemInfo>,
    pub components: Vec<HardwareComponent>,
}

fn power_word(doc: &Value) -> Option<&'static str> {
    match doc.get("PowerState").and_then(|v| v.as_str())? {
        "On" => Some("on"),
        "Off" => Some("off"),
        "PoweringOn" => Some("powering-on"),
        "PoweringOff" => Some("powering-off"),
        "Paused" => Some("paused"),
        _ => None,
    }
}

fn system_info(doc: &Value) -> Option<SystemInfo> {
    Some(SystemInfo {
        key: component_key(doc)?,
        ids: crate::features::system_id::ids(
            doc.get("UUID").and_then(|v| v.as_str()),
            doc.get("SerialNumber").and_then(|v| v.as_str()),
        ),
        manufacturer: str_field(doc, "Manufacturer"),
        model: str_field(doc, "Model"),
        power_state: power_word(doc),
        health: status_health(doc),
    })
}

/// Counts the requests of one walk, so a huge (or lying) tree cannot run away.
struct Budgeted<'a, E> {
    fetch: &'a mut dyn FnMut(&str) -> std::result::Result<Value, E>,
    left: usize,
}

impl<E> Budgeted<'_, E> {
    /// `None` once the budget is spent: the walk stops reading.
    fn get(&mut self, path: &str) -> Option<std::result::Result<Value, E>> {
        if self.left == 0 {
            return None;
        }
        self.left -= 1;
        Some((self.fetch)(path))
    }

    fn ok(&mut self, path: &str) -> Option<Value> {
        self.get(path)?.ok()
    }
}

/// Walk a controller: Systems (overall health, identity, then Storage),
/// Chassis (fans, health-tracked temperatures, power supplies) and, with
/// `with_controller`, its own Managers entry. `fetch` reads one document by
/// its path on the controller. A document that fails is skipped; only when
/// neither Systems nor Chassis could be read is the walk a failure, with
/// Systems' error, which says why (refused, unreachable).
pub(crate) fn walk<E>(
    fetch: &mut dyn FnMut(&str) -> std::result::Result<Value, E>,
    include_identifiers: bool,
    with_controller: bool,
) -> std::result::Result<Walk, E> {
    let mut at = Budgeted {
        fetch,
        left: MAX_BMC_REQUESTS,
    };
    let mut found = Walk::default();

    // Systems → overall health (+ optional Storage). Capturing the system
    // health first means OpenBMC / no-RAID / iLO4 hosts (which expose no
    // Redfish Storage) still report a meaningful signal instead of nothing.
    let systems = at.get("/redfish/v1/Systems");
    let systems_error = match systems {
        Some(Ok(systems)) => {
            for system_ref in member_refs(&systems) {
                if found.components.len() >= MAX_COMPONENTS {
                    break;
                }
                let Some(system) = at.ok(&system_ref) else {
                    continue;
                };
                found.systems.extend(system_info(&system));
                found.components.extend(system_component(&system));
                walk_storage(&mut at, &system, include_identifiers, &mut found.components);
            }
            None
        }
        Some(Err(e)) => Some(e),
        None => None,
    };

    // Chassis → Thermal (fans + temperatures) and Power (PSUs). Present on
    // iDRAC, iLO and OpenBMC even when there is no Redfish Storage, and the
    // signals operators actually alert on (a dead fan, a failed PSU).
    let mut watts = None;
    let chassis_read = match at.get("/redfish/v1/Chassis") {
        Some(Ok(chassis_col)) => {
            for chassis_ref in member_refs(&chassis_col) {
                if found.components.len() >= MAX_COMPONENTS {
                    break;
                }
                let Some(chassis) = at.ok(&chassis_ref) else {
                    continue;
                };
                let chassis_key = component_key(&chassis).unwrap_or_else(|| "chassis".to_string());
                if let Some(thermal) = odata_ref(chassis.get("Thermal")).and_then(|r| at.ok(&r)) {
                    found
                        .components
                        .extend(thermal_components(&thermal, &chassis_key));
                }
                if let Some(power) = odata_ref(chassis.get("Power")).and_then(|r| at.ok(&r)) {
                    watts = watts.or_else(|| consumed_watts(&power));
                    found
                        .components
                        .extend(power_components(&power, &chassis_key));
                }
            }
            true
        }
        _ => false,
    };
    if let Some(e) = systems_error {
        if !chassis_read {
            return Err(e);
        }
    }

    if with_controller {
        found.controller = at
            .ok("/redfish/v1/Managers")
            .and_then(|managers| member_refs(&managers).into_iter().next())
            .and_then(|first| at.ok(&first))
            .map(|manager| ControllerInfo {
                model: str_field(&manager, "Model"),
                firmware: str_field(&manager, "FirmwareVersion"),
            });
    }

    found.components.truncate(MAX_COMPONENTS);
    attach_consumed_watts(&mut found.components, watts);
    Ok(found)
}

/// Walk a `ComputerSystem`'s Storage subsystem into drive/volume/controller
/// components. Storage is optional in Redfish, so a missing or unreadable
/// subsystem is not an error — the caller keeps the system health it already
/// captured.
fn walk_storage<E>(
    at: &mut Budgeted<'_, E>,
    system: &Value,
    include_identifiers: bool,
    components: &mut Vec<HardwareComponent>,
) {
    let Some(storage_col) = odata_ref(system.get("Storage")).and_then(|r| at.ok(&r)) else {
        return;
    };
    for storage_ref in member_refs(&storage_col) {
        if components.len() >= MAX_COMPONENTS {
            break;
        }
        let Some(storage) = at.ok(&storage_ref) else {
            continue;
        };
        components.extend(controller_components(&storage));

        let drive_refs: Vec<String> = storage
            .get("Drives")
            .and_then(|v| v.as_array())
            .map(|drives| drives.iter().filter_map(|d| odata_ref(Some(d))).collect())
            .unwrap_or_default();
        for drive_ref in drive_refs {
            if components.len() >= MAX_COMPONENTS {
                break;
            }
            if let Some(doc) = at.ok(&drive_ref) {
                components.extend(drive_component(&doc, include_identifiers));
            }
        }

        if let Some(volumes) = odata_ref(storage.get("Volumes")).and_then(|r| at.ok(&r)) {
            for volume_ref in member_refs(&volumes) {
                if components.len() >= MAX_COMPONENTS {
                    break;
                }
                if let Some(doc) = at.ok(&volume_ref) {
                    components.extend(volume_component(&doc));
                }
            }
        }
    }
}

// ── What the account may do ─────────────────────────────────────

/// Requests one check may make: the account service, its accounts (iDRAC
/// has 16 slots, iLO and OpenBMC fewer in practice) and a role.
const MAX_ACCOUNT_REQUESTS: usize = 40;

/// The standard privileges a read-only role holds: logging in, and changing
/// its own password (Redfish's `ReadOnly` role, DSP8011).
const READ_ONLY_PRIVILEGES: [&str; 2] = ["Login", "ConfigureSelf"];

/// What the account the agent reads with may do on the controller. The agent
/// only ever sends GET, so this is about what a leaked copy of the password
/// could do, not about what the agent does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rights {
    /// No privilege beyond logging in and changing its own password.
    ReadOnly,
    /// Its role, and the privileges past read-only that it holds (empty when
    /// only the role's name was readable).
    More {
        role: String,
        privileges: Vec<String>,
    },
    /// The controller did not show the account or its role.
    Unknown,
}

/// A role name that may stand in a path: Redfish's role ids are words.
fn path_word(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 64
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn strings(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(|v| v.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|i| i.as_str())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// HPE iLO keeps an account's rights in `Oem.Hpe.Privileges` as well as in
/// its role, and an account's privileges can be ticked one by one in iLO's
/// own pages: every one set beyond `LoginPriv` counts.
fn ilo_privileges(account: &Value) -> Vec<String> {
    account
        .pointer("/Oem/Hpe/Privileges")
        .and_then(|v| v.as_object())
        .map(|privileges| {
            privileges
                .iter()
                .filter(|(name, set)| name.as_str() != "LoginPriv" && set.as_bool() == Some(true))
                .map(|(name, _)| name.clone())
                .collect()
        })
        .unwrap_or_default()
}

/// What the controller's account `user` may do, read with GETs alone: its
/// `ManagerAccount` (found by `UserName` among the account service's
/// accounts), then the `Role` it names. Read once, where the account is set
/// up and when the poller starts, never on every poll.
pub(crate) fn account_rights<E>(
    fetch: &mut dyn FnMut(&str) -> std::result::Result<Value, E>,
    user: &str,
) -> Rights {
    let mut at = Budgeted {
        fetch,
        left: MAX_ACCOUNT_REQUESTS,
    };
    let service = at.ok("/redfish/v1/AccountService");
    let accounts_path = service
        .as_ref()
        .and_then(|s| odata_ref(s.get("Accounts")))
        .unwrap_or_else(|| "/redfish/v1/AccountService/Accounts".to_string());
    let roles_path = service
        .as_ref()
        .and_then(|s| odata_ref(s.get("Roles")))
        .unwrap_or_else(|| "/redfish/v1/AccountService/Roles".to_string());
    let Some(accounts) = at.ok(&accounts_path) else {
        return Rights::Unknown;
    };
    // A controller that lets a read-only account see only itself answers
    // the other accounts with an error: they are skipped.
    let Some(account) = member_refs(&accounts).into_iter().find_map(|path| {
        at.ok(&path)
            .filter(|a| str_field(a, "UserName").as_deref() == Some(user))
    }) else {
        return Rights::Unknown;
    };
    let Some(role) = str_field(&account, "RoleId").filter(|r| !r.is_empty()) else {
        return Rights::Unknown;
    };
    let role_path = odata_ref(account.pointer("/Links/Role")).or_else(|| {
        path_word(&role).then(|| format!("{}/{role}", roles_path.trim_end_matches('/')))
    });
    let mut privileges = ilo_privileges(&account);
    match role_path.and_then(|path| at.ok(&path)) {
        Some(role_doc) => {
            privileges.extend(
                strings(role_doc.get("AssignedPrivileges"))
                    .into_iter()
                    .filter(|p| !READ_ONLY_PRIVILEGES.contains(&p.as_str())),
            );
            // Vendor privileges (iDRAC's virtual console, virtual media,
            // debug commands, …) are never read-only ones.
            privileges.extend(strings(role_doc.get("OemPrivileges")));
        }
        // The role's own document unreadable: its standard name is all
        // there is to go on, and a custom role's name says nothing.
        None => match role.as_str() {
            "ReadOnly" => {}
            "Administrator" | "Operator" => {
                return Rights::More { role, privileges };
            }
            _ => return Rights::Unknown,
        },
    }
    privileges.sort();
    privileges.dedup();
    if privileges.is_empty() {
        Rights::ReadOnly
    } else {
        Rights::More { role, privileges }
    }
}

/// One line on what an account other than a read-only one could do, for
/// where it is set up and the agent's log; `None` for a read-only one.
pub fn rights_warning(user: &str, rights: &Rights) -> Option<String> {
    const FIX: &str = "ConnLog only reads, so a read-only account is enough: https://connlog.com/integrations/idrac#account (iDRAC), https://connlog.com/integrations/ilo#account (iLO)";
    match rights {
        Rights::ReadOnly => None,
        Rights::More { role, privileges } if privileges.is_empty() => Some(format!(
            "The BMC account {user} has the {role} role, which can change the controller. {FIX}"
        )),
        Rights::More { role, privileges } => Some(format!(
            "The BMC account {user} has the {role} role, with {}: it can change the controller. {FIX}",
            privileges.join(", ")
        )),
        Rights::Unknown => Some(format!(
            "Could not tell whether the BMC account {user} is read-only: the controller did not show it or its role. {FIX}"
        )),
    }
}

// ── Platform reporter ───────────────────────────────────────────

pub(crate) struct PlatformReporter {
    http: reqwest::blocking::Client,
    url: String,
    token: String,
}

impl PlatformReporter {
    pub(crate) fn new(platform_endpoint: &str, token: String) -> Result<Self> {
        let http = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(REPORT_TIMEOUT_SECS))
            // SECURITY: same rationale as the heartbeat client — never follow
            // a redirect that could leak the bearer token to another host.
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("connlog-agent/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("Failed to create hardware report HTTP client")?;
        Ok(Self {
            http,
            url: format!(
                "{}/api/agents/hardware-health",
                platform_endpoint.trim_end_matches('/')
            ),
            token,
        })
    }

    pub(crate) fn send(&self, report: &HardwareHealthReport) -> Result<()> {
        let response = self
            .http
            .post(&self.url)
            .bearer_auth(&self.token)
            .json(report)
            .send()
            .context("Hardware report request failed")?;
        let status = response.status();
        if !status.is_success() {
            return Err(anyhow!("Platform rejected hardware report: HTTP {status}"));
        }
        Ok(())
    }
}

// ── Poller thread ───────────────────────────────────────────────

fn unix_ms_now() -> u64 {
    crate::clock::now_unix_millis().min(u64::MAX as u128) as u64
}

/// Stop-aware sleep in 500ms ticks; Err(()) when shutdown was requested.
fn interruptible_sleep(stop: &AtomicBool, total: Duration) -> Result<(), ()> {
    let deadline = Instant::now() + total;
    while Instant::now() < deadline {
        if stop.load(Ordering::SeqCst) {
            return Err(());
        }
        thread::sleep(Duration::from_millis(500));
    }
    Ok(())
}

/// Spawn the BMC poller thread when BMC is configured (endpoint + username +
/// password via `--bmc-*` flags or `CONNLOG_BMC_*` / agent.conf). Returns
/// `None` (and stays completely inert) otherwise.
pub fn spawn_if_configured(
    stop: Arc<AtomicBool>,
    bmc_config: Option<BmcConfig>,
    platform_endpoint: String,
    token: String,
    include_identifiers: bool,
) -> Option<thread::JoinHandle<()>> {
    let config = bmc_config?;
    info!(
        "✓ BMC hardware health poller enabled (endpoint={}, interval={}s)",
        config.endpoint, config.poll_interval_secs
    );

    let handle = thread::Builder::new()
        .name("bmc-poller".to_string())
        .spawn(move || {
            run_poller(
                &stop,
                config,
                &platform_endpoint,
                token,
                include_identifiers,
            )
        })
        .ok()?;
    Some(handle)
}

/// A failed poll as the log says it, down to its cause: a refused certificate
/// and a controller out of reach are the same "request failed" at the top. A
/// certificate names the setting that accepts it, since most BMCs sign their
/// own.
fn poll_failure(e: &anyhow::Error, insecure_tls: bool) -> String {
    let cause = format!("{e:#}");
    let fix = if !insecure_tls && cause.contains("certificate") {
        ". To accept the BMC's own certificate: sudo connlog-agent config set bmc-insecure-tls=on"
    } else {
        ""
    };
    format!("BMC poll failed (will retry next poll): {cause}{fix}")
}

fn run_poller(
    stop: &AtomicBool,
    config: BmcConfig,
    platform_endpoint: &str,
    token: String,
    include_identifiers: bool,
) {
    let interval = Duration::from_secs(config.poll_interval_secs);
    let redfish = match RedfishClient::new(config, include_identifiers) {
        Ok(client) => client,
        Err(e) => {
            warn!("BMC poller disabled: {e}");
            return;
        }
    };
    let reporter = match PlatformReporter::new(platform_endpoint, token) {
        Ok(reporter) => reporter,
        Err(e) => {
            warn!("BMC poller disabled: {e}");
            return;
        }
    };

    if interruptible_sleep(stop, Duration::from_secs(INITIAL_POLL_DELAY_SECS)).is_err() {
        return;
    }
    // Once a start: the account is set up by hand in agent.conf, where
    // nothing else would say that it can do more than read.
    match rights_warning(&redfish.config.username, &redfish.rights()) {
        Some(line) => warn!("{line}"),
        None => info!("BMC account is read-only"),
    }

    loop {
        match redfish.collect_components() {
            Ok(components) => {
                let degraded = components
                    .iter()
                    .filter(|c| c.health != Health::Ok || c.failure_predicted)
                    .count();
                info!(
                    "BMC poll: {} hardware component(s), {} not healthy",
                    components.len(),
                    degraded
                );
                let report = HardwareHealthReport {
                    source: "redfish",
                    collected_at_unix_ms: unix_ms_now(),
                    components,
                };
                if let Err(e) = reporter.send(&report) {
                    warn!("Hardware report failed (will retry next poll): {e:#}");
                }
            }
            Err(e) => {
                warn!("{}", poll_failure(&e, redfish.config.insecure_tls));
            }
        }

        if interruptible_sleep(stop, interval).is_err() {
            return;
        }
    }
}

// ── Tests ───────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn lookup<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |key: &str| {
            pairs
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| v.to_string())
        }
    }

    // ── config gating ───────────────────────────────────────────

    #[test]
    fn config_requires_endpoint_username_and_password() {
        assert!(BmcConfig::from_lookup(lookup(&[])).is_none());
        assert!(BmcConfig::from_lookup(lookup(&[
            ("CONNLOG_BMC_ENDPOINT", "https://10.0.0.5"),
            ("CONNLOG_BMC_USERNAME", "monitor"),
        ]))
        .is_none());
        assert!(BmcConfig::from_lookup(lookup(&[
            ("CONNLOG_BMC_ENDPOINT", "https://10.0.0.5"),
            ("CONNLOG_BMC_USERNAME", "monitor"),
            ("CONNLOG_BMC_PASSWORD", "  "),
        ]))
        .is_none());

        let config = BmcConfig::from_lookup(lookup(&[
            ("CONNLOG_BMC_ENDPOINT", "https://10.0.0.5/"),
            ("CONNLOG_BMC_USERNAME", "monitor"),
            ("CONNLOG_BMC_PASSWORD", "secret"),
        ]))
        .expect("complete config must parse");
        assert_eq!(
            config.endpoint, "https://10.0.0.5",
            "trailing slash stripped"
        );
        assert_eq!(config.poll_interval_secs, DEFAULT_POLL_INTERVAL_SECS);
        assert!(!config.insecure_tls);
    }

    #[test]
    fn a_failed_poll_says_its_cause_and_the_setting_for_a_certificate() {
        let refused = anyhow!("invalid peer certificate: UnknownIssuer")
            .context("BMC request failed: /redfish/v1/Systems");
        let said = poll_failure(&refused, false);
        assert!(said.contains("/redfish/v1/Systems: invalid peer certificate"));
        assert!(said.ends_with("config set bmc-insecure-tls=on"), "{said}");
        assert!(!poll_failure(&refused, true).contains("config set"));

        let away = anyhow!("Connection refused").context("BMC request failed: /redfish/v1/Systems");
        let said = poll_failure(&away, false);
        assert!(said.ends_with("Connection refused"), "{said}");
    }

    #[test]
    fn config_clamps_poll_interval() {
        let base = [
            ("CONNLOG_BMC_ENDPOINT", "https://bmc"),
            ("CONNLOG_BMC_USERNAME", "u"),
            ("CONNLOG_BMC_PASSWORD", "p"),
        ];

        let mut fast = base.to_vec();
        fast.push(("CONNLOG_BMC_POLL_INTERVAL_SECS", "5"));
        assert_eq!(
            BmcConfig::from_lookup(lookup(&fast))
                .unwrap()
                .poll_interval_secs,
            MIN_POLL_INTERVAL_SECS,
            "sub-minute polling would hammer the BMC"
        );

        let mut slow = base.to_vec();
        slow.push(("CONNLOG_BMC_POLL_INTERVAL_SECS", "999999"));
        assert_eq!(
            BmcConfig::from_lookup(lookup(&slow))
                .unwrap()
                .poll_interval_secs,
            MAX_POLL_INTERVAL_SECS
        );
    }

    #[test]
    fn config_parses_insecure_tls_opt_in() {
        let base = [
            ("CONNLOG_BMC_ENDPOINT", "https://bmc"),
            ("CONNLOG_BMC_USERNAME", "u"),
            ("CONNLOG_BMC_PASSWORD", "p"),
            ("CONNLOG_BMC_INSECURE_TLS", "TRUE"),
        ];
        assert!(BmcConfig::from_lookup(lookup(&base)).unwrap().insecure_tls);
    }

    // ── Redfish extraction ──────────────────────────────────────

    fn idrac_drive(health: &str, predicted: bool) -> Value {
        json!({
            "@odata.id": "/redfish/v1/Systems/System.Embedded.1/Storage/RAID.Integrated.1-1/Drives/Disk.Bay.0",
            "Id": "Disk.Bay.0:Enclosure.Internal.0-1:RAID.Integrated.1-1",
            "Name": "Physical Disk 0:1:0",
            "Model": "ST4000NM0023",
            "SerialNumber": "Z1Z8Ls9K",
            "MediaType": "HDD",
            "CapacityBytes": 4000787030016u64,
            "FailurePredicted": predicted,
            "PredictedMediaLifeLeftPercent": null,
            "Status": { "Health": health, "State": "Enabled" }
        })
    }

    #[test]
    fn drive_component_maps_idrac_fields() {
        let component = drive_component(&idrac_drive("OK", false), true).expect("drive must map");
        assert_eq!(component.component_type, "drive");
        assert_eq!(
            component.component_key,
            "Disk.Bay.0:Enclosure.Internal.0-1:RAID.Integrated.1-1"
        );
        assert_eq!(component.name, "Physical Disk 0:1:0");
        assert_eq!(component.health, Health::Ok);
        assert_eq!(component.state.as_deref(), Some("Enabled"));
        assert!(!component.failure_predicted);
        assert_eq!(
            component.attributes.get("model").and_then(|v| v.as_str()),
            Some("ST4000NM0023")
        );
        assert_eq!(
            component
                .attributes
                .get("serial_number")
                .and_then(|v| v.as_str()),
            Some("Z1Z8Ls9K")
        );
        assert!(
            !component.attributes.contains_key("media_life_left_percent"),
            "null attributes must be omitted"
        );
    }

    #[test]
    fn drive_component_omits_serial_number_unless_identifiers_are_shared() {
        let component = drive_component(&idrac_drive("OK", false), false).expect("drive must map");
        assert!(
            !component.attributes.contains_key("serial_number"),
            "serial numbers leave the host only with the system-info opt-in"
        );
        assert_eq!(
            component.attributes.get("model").and_then(|v| v.as_str()),
            Some("ST4000NM0023"),
            "non-identifying attributes are still reported"
        );
    }

    fn client_for(endpoint: &str) -> RedfishClient {
        let config = BmcConfig {
            endpoint: endpoint.to_string(),
            username: "u".to_string(),
            password: "p".to_string(),
            poll_interval_secs: 60,
            insecure_tls: false,
        };
        RedfishClient::new(config, true).expect("client")
    }

    #[test]
    fn resource_url_stays_on_the_configured_bmc() {
        let client = client_for("https://10.0.0.120");
        let url = client
            .resource_url("/redfish/v1/Systems/System.Embedded.1")
            .expect("absolute path resolves");
        assert_eq!(
            url.as_str(),
            "https://10.0.0.120/redfish/v1/Systems/System.Embedded.1"
        );
        let with_port = client_for("https://bmc.example:8443");
        assert_eq!(
            with_port.resource_url("/redfish/v1").unwrap().as_str(),
            "https://bmc.example:8443/redfish/v1"
        );
    }

    #[test]
    fn resource_url_refuses_paths_that_would_leave_the_bmc() {
        let client = client_for("https://10.0.0.120");
        for path in [
            "@evil.example/x",
            "//evil.example/redfish/v1",
            "https://evil.example/redfish/v1",
            "redfish/v1",
            "",
        ] {
            assert!(
                client.resource_url(path).is_err(),
                "{path:?} must not be fetched with BMC credentials"
            );
        }
    }

    #[test]
    fn redfish_client_rejects_endpoints_without_a_host() {
        for endpoint in ["10.0.0.120", "file:///etc/passwd", "https://"] {
            let config = BmcConfig {
                endpoint: endpoint.to_string(),
                username: "u".to_string(),
                password: "p".to_string(),
                poll_interval_secs: 60,
                insecure_tls: false,
            };
            assert!(RedfishClient::new(config, true).is_err(), "{endpoint:?}");
        }
    }

    #[test]
    fn drive_component_flags_critical_and_predicted_failure() {
        let critical = drive_component(&idrac_drive("Critical", true), true).unwrap();
        assert_eq!(critical.health, Health::Critical);
        assert!(critical.failure_predicted);

        let warning = drive_component(&idrac_drive("Warning", false), true).unwrap();
        assert_eq!(warning.health, Health::Warning);
    }

    #[test]
    fn drive_component_skips_absent_bays() {
        let absent = json!({
            "Id": "Disk.Bay.3",
            "Name": "Empty Bay",
            "Status": { "Health": null, "State": "Absent" }
        });
        assert!(
            drive_component(&absent, true).is_none(),
            "empty bays are not components"
        );
    }

    #[test]
    fn unknown_health_maps_to_unknown() {
        let doc = json!({
            "Id": "Disk.Bay.1",
            "Name": "Disk 1",
            "Status": { "Health": null, "State": "Enabled" }
        });
        assert_eq!(drive_component(&doc, true).unwrap().health, Health::Unknown);
    }

    #[test]
    fn volume_component_maps_raid_state() {
        let doc = json!({
            "@odata.id": "/redfish/v1/Systems/1/Storage/0/Volumes/1",
            "Id": "1",
            "Name": "System RAID1",
            "RAIDType": "RAID1",
            "CapacityBytes": 500000000000u64,
            "Status": { "Health": "Critical", "State": "Enabled" }
        });
        let component = volume_component(&doc).expect("volume must map");
        assert_eq!(component.component_type, "volume");
        assert_eq!(component.health, Health::Critical);
        assert_eq!(
            component
                .attributes
                .get("raid_type")
                .and_then(|v| v.as_str()),
            Some("RAID1")
        );
    }

    #[test]
    fn controller_components_read_embedded_array() {
        // iLO-style storage document with an embedded controller.
        let storage = json!({
            "Id": "DE00A000",
            "StorageControllers": [{
                "MemberId": "0",
                "Name": "HPE Smart Array P408i-a SR Gen10",
                "Model": "P408i-a",
                "FirmwareVersion": "2.65",
                "Status": { "Health": "Warning", "State": "Enabled" }
            }]
        });
        let components = controller_components(&storage);
        assert_eq!(components.len(), 1);
        assert_eq!(components[0].component_type, "controller");
        assert_eq!(components[0].component_key, "DE00A000/0");
        assert_eq!(components[0].health, Health::Warning);
        assert_eq!(
            components[0]
                .attributes
                .get("firmware_version")
                .and_then(|v| v.as_str()),
            Some("2.65")
        );
    }

    #[test]
    fn member_refs_walks_collections() {
        let collection = json!({
            "Members": [
                { "@odata.id": "/redfish/v1/Systems/1" },
                { "@odata.id": "/redfish/v1/Systems/2" },
                { "unexpected": true }
            ]
        });
        assert_eq!(
            member_refs(&collection),
            vec!["/redfish/v1/Systems/1", "/redfish/v1/Systems/2"]
        );
        assert!(member_refs(&json!({})).is_empty());
    }

    // ── system / thermal / power extraction ─────────────────────

    #[test]
    fn system_component_rolls_up_health() {
        // OpenBMC-style system: no Storage subsystem, but an overall health
        // plus CPU/RAM summaries — the signal that makes OpenBMC report at all.
        let doc = json!({
            "@odata.id": "/redfish/v1/Systems/system",
            "Id": "system",
            "Name": "OpenBMC System",
            "Manufacturer": "OpenBMC",
            "PowerState": "On",
            "ProcessorSummary": { "Status": { "Health": "OK" } },
            "MemorySummary": { "Status": { "Health": "Warning" } },
            "Status": { "Health": "Warning", "State": "Enabled" }
        });
        let c = system_component(&doc).expect("system must map");
        assert_eq!(c.component_type, "system");
        assert_eq!(c.component_key, "system/system");
        assert_eq!(c.health, Health::Warning);
        assert_eq!(c.state.as_deref(), Some("Enabled"));
        assert!(!c.failure_predicted);
        assert_eq!(
            c.attributes
                .get("memory_summary_health")
                .and_then(|v| v.as_str()),
            Some("Warning")
        );
        assert_eq!(
            c.attributes
                .get("processor_summary_health")
                .and_then(|v| v.as_str()),
            Some("OK")
        );
    }

    #[test]
    fn thermal_components_map_fans_and_health_tracked_temps() {
        let thermal = json!({
            "Fans": [
                { "MemberId": "0", "Name": "Fan 1A", "Reading": 4680, "ReadingUnits": "RPM",
                  "Status": { "Health": "OK", "State": "Enabled" } },
                { "MemberId": "1", "Name": "Fan 2A",
                  "Status": { "Health": "Critical", "State": "Enabled" } },
                { "MemberId": "9", "Name": "Fan Empty", "Status": { "State": "Absent" } }
            ],
            "Temperatures": [
                { "MemberId": "0", "Name": "Inlet Temp", "ReadingCelsius": 22,
                  "UpperThresholdCritical": 47, "Status": { "Health": "OK", "State": "Enabled" } },
                // Bare reading with no Status/Health — must be skipped as noise.
                { "MemberId": "5", "Name": "DIMM Zone", "ReadingCelsius": 30 }
            ]
        });
        let components = thermal_components(&thermal, "System.Chassis.1");
        // 2 fans (absent skipped) + 1 temperature (bare reading skipped).
        assert_eq!(components.len(), 3);

        let fan = components.iter().find(|c| c.name == "Fan 1A").unwrap();
        assert_eq!(fan.component_type, "fan");
        assert_eq!(fan.component_key, "System.Chassis.1/fan/0");
        assert_eq!(fan.health, Health::Ok);
        assert_eq!(
            fan.attributes.get("reading").and_then(|v| v.as_u64()),
            Some(4680)
        );

        assert_eq!(
            components
                .iter()
                .find(|c| c.name == "Fan 2A")
                .unwrap()
                .health,
            Health::Critical
        );

        let temp = components
            .iter()
            .find(|c| c.component_type == "temperature")
            .unwrap();
        assert_eq!(temp.name, "Inlet Temp");
        assert_eq!(temp.component_key, "System.Chassis.1/temp/0");
        assert_eq!(
            temp.attributes
                .get("reading_celsius")
                .and_then(|v| v.as_i64()),
            Some(22)
        );
        assert!(
            !components.iter().any(|c| c.name == "DIMM Zone"),
            "temperature sensors without a health status are skipped"
        );
    }

    #[test]
    fn power_components_map_supplies_and_skip_absent() {
        let power = json!({
            "PowerSupplies": [
                { "MemberId": "0", "Name": "PSU 1", "Model": "PWR-1200W", "LineInputVoltage": 230,
                  "LastPowerOutputWatts": 210, "Status": { "Health": "OK", "State": "Enabled" } },
                { "MemberId": "1", "Name": "PSU 2",
                  "Status": { "Health": "Critical", "State": "Enabled" } },
                { "MemberId": "2", "Name": "PSU 3", "Status": { "State": "Absent" } }
            ]
        });
        let components = power_components(&power, "System.Chassis.1");
        assert_eq!(components.len(), 2, "absent PSU bay skipped");
        let psu = &components[0];
        assert_eq!(psu.component_type, "psu");
        assert_eq!(psu.component_key, "System.Chassis.1/psu/0");
        assert_eq!(psu.health, Health::Ok);
        assert_eq!(
            psu.attributes.get("model").and_then(|v| v.as_str()),
            Some("PWR-1200W")
        );
        assert_eq!(components[1].health, Health::Critical);
        assert!(psu.attributes.get("power_input_watts").is_none());
    }

    #[test]
    fn power_readings_are_kept_where_the_controller_gives_them() {
        let power = json!({
            "PowerControl": [{ "PowerConsumedWatts": 236 }],
            "PowerSupplies": [
                { "MemberId": "0", "Name": "PSU 1", "PowerInputWatts": 248,
                  "Status": { "Health": "OK", "State": "Enabled" } }
            ]
        });
        let psu = &power_components(&power, "System.Embedded.1")[0];
        assert_eq!(psu.attributes["power_input_watts"], 248);
        assert_eq!(consumed_watts(&power), Some(json!(236.0)));
        assert_eq!(consumed_watts(&json!({ "PowerControl": [{}] })), None);
        assert_eq!(
            consumed_watts(&json!({ "PowerControl": [{ "PowerConsumedWatts": "236" }] })),
            None,
            "only a number"
        );
    }

    #[test]
    fn the_draw_goes_on_the_one_computer_only() {
        let system = |key: &str| HardwareComponent {
            component_type: "system",
            component_key: key.to_string(),
            name: key.to_string(),
            health: Health::Ok,
            state: None,
            failure_predicted: false,
            attributes: serde_json::Map::new(),
        };
        let mut one = vec![system("System.Embedded.1")];
        attach_consumed_watts(&mut one, Some(json!(236.0)));
        assert_eq!(one[0].attributes["power_consumed_watts"], 236.0);

        // A blade enclosure's draw is no one blade's.
        let mut blades = vec![system("Blade.1"), system("Blade.2")];
        attach_consumed_watts(&mut blades, Some(json!(1800.0)));
        assert!(blades.iter().all(|b| b.attributes.is_empty()));
    }

    // ── wire format contract ────────────────────────────────────
    //
    // Pins the JSON shape consumed by the platform's
    // `hardwareHealthReportSchema` in
    // `apps/web/src/features/servers/server/services/hardware-health.service.ts`.
    // Change both sides in the same PR or ingestion breaks.

    #[test]
    fn report_wire_format_is_snake_case_with_upper_health() {
        let report = HardwareHealthReport {
            source: "redfish",
            collected_at_unix_ms: 1234,
            components: vec![drive_component(&idrac_drive("Critical", true), true).unwrap()],
        };
        let value: Value = serde_json::from_str(&serde_json::to_string(&report).unwrap()).unwrap();

        assert_eq!(value["source"], "redfish");
        assert_eq!(value["collected_at_unix_ms"], 1234);
        let component = &value["components"][0];
        assert_eq!(component["component_type"], "drive");
        assert_eq!(
            component["health"], "CRITICAL",
            "health must serialize UPPERCASE"
        );
        assert_eq!(component["failure_predicted"], true);
        assert!(component.get("component_key").is_some());
        assert!(component.get("name").is_some());
        assert!(component.get("state").is_some());
        assert!(component["attributes"].is_object());
    }

    // ── account_rights ──────────────────────────────────────────

    /// A controller as a map of documents; anything else answers 403.
    fn rights_of(docs: &[(String, Value)], user: &str) -> Rights {
        let tree: std::collections::HashMap<&str, &Value> = docs
            .iter()
            .map(|(path, doc)| (path.as_str(), doc))
            .collect();
        let mut fetch = |path: &str| tree.get(path).map(|doc| (*doc).clone()).ok_or(403);
        account_rights(&mut fetch, user)
    }

    /// The account service, and one account per `(user, role)`.
    fn accounts(roles: &[(&str, &str)]) -> Vec<(String, Value)> {
        let path = |i: usize| format!("/redfish/v1/AccountService/Accounts/{i}");
        let mut docs = vec![
            (
                "/redfish/v1/AccountService".to_string(),
                json!({
                    "Accounts": { "@odata.id": "/redfish/v1/AccountService/Accounts" },
                    "Roles": { "@odata.id": "/redfish/v1/AccountService/Roles" },
                }),
            ),
            (
                "/redfish/v1/AccountService/Accounts".to_string(),
                json!({
                    "Members": (1..=roles.len())
                        .map(|i| json!({ "@odata.id": path(i) }))
                        .collect::<Vec<_>>(),
                }),
            ),
        ];
        for (i, (user, role)) in roles.iter().enumerate() {
            docs.push((path(i + 1), json!({ "UserName": user, "RoleId": role })));
        }
        docs
    }

    fn role(id: &str, assigned: &[&str], oem: &[&str]) -> (String, Value) {
        (
            format!("/redfish/v1/AccountService/Roles/{id}"),
            json!({ "Id": id, "AssignedPrivileges": assigned, "OemPrivileges": oem }),
        )
    }

    #[test]
    fn a_read_only_role_is_read_only() {
        let mut docs = accounts(&[("root", "Administrator"), ("monitor", "ReadOnly")]);
        docs.push(role("ReadOnly", &["Login", "ConfigureSelf"], &[]));
        assert_eq!(rights_of(&docs, "monitor"), Rights::ReadOnly);
        assert_eq!(rights_warning("monitor", &Rights::ReadOnly), None);
    }

    #[test]
    fn an_administrator_says_what_it_adds() {
        let mut docs = accounts(&[("root", "Administrator")]);
        docs.push(role(
            "Administrator",
            &[
                "Login",
                "ConfigureManager",
                "ConfigureUsers",
                "ConfigureComponents",
            ],
            &["AccessVirtualConsole"],
        ));
        let rights = rights_of(&docs, "root");
        assert_eq!(
            rights,
            Rights::More {
                role: "Administrator".into(),
                privileges: vec![
                    "AccessVirtualConsole".into(),
                    "ConfigureComponents".into(),
                    "ConfigureManager".into(),
                    "ConfigureUsers".into(),
                ],
            }
        );
        let line = rights_warning("root", &rights).unwrap();
        assert!(line.contains("root has the Administrator role, with AccessVirtualConsole"));
        assert!(line.contains("#account"));
    }

    #[test]
    fn a_custom_role_is_judged_by_its_privileges() {
        // iDRAC's custom role: read-only by its privileges, whatever its name.
        let mut docs = accounts(&[("monitor", "Custom")]);
        docs.push(role("Custom", &["Login"], &[]));
        assert_eq!(rights_of(&docs, "monitor"), Rights::ReadOnly);
        let mut docs = accounts(&[("monitor", "Custom")]);
        docs.push(role("Custom", &["Login"], &["ClearLogs"]));
        assert!(matches!(rights_of(&docs, "monitor"), Rights::More { .. }));
    }

    #[test]
    fn the_role_name_is_used_only_when_its_document_is_not_readable() {
        let docs = accounts(&[
            ("monitor", "ReadOnly"),
            ("ops", "Operator"),
            ("odd", "Custom"),
        ]);
        assert_eq!(rights_of(&docs, "monitor"), Rights::ReadOnly);
        assert_eq!(
            rights_of(&docs, "ops"),
            Rights::More {
                role: "Operator".into(),
                privileges: vec![]
            }
        );
        assert_eq!(rights_of(&docs, "odd"), Rights::Unknown);
    }

    #[test]
    fn an_ilo_account_counts_its_own_privileges() {
        let mut docs = accounts(&[("monitor", "ReadOnly")]);
        docs[2].1["Oem"] = json!({ "Hpe": { "Privileges": {
            "LoginPriv": true,
            "RemoteConsolePriv": false,
            "VirtualPowerAndResetPriv": true,
        } } });
        docs.push(role("ReadOnly", &["Login", "ConfigureSelf"], &[]));
        assert_eq!(
            rights_of(&docs, "monitor"),
            Rights::More {
                role: "ReadOnly".into(),
                privileges: vec!["VirtualPowerAndResetPriv".into()],
            }
        );
    }

    #[test]
    fn an_account_the_controller_does_not_show_is_unknown() {
        assert_eq!(rights_of(&[], "monitor"), Rights::Unknown);
        let docs = accounts(&[("root", "Administrator")]);
        assert_eq!(rights_of(&docs, "monitor"), Rights::Unknown);
        assert!(rights_warning("monitor", &Rights::Unknown)
            .unwrap()
            .starts_with("Could not tell"));
    }

    #[test]
    fn a_role_id_that_is_not_a_word_is_never_put_in_a_path() {
        let docs = accounts(&[("monitor", "../../Managers")]);
        assert_eq!(rights_of(&docs, "monitor"), Rights::Unknown);
    }
}
