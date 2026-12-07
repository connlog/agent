//! A server's management controller (Dell iDRAC, HPE iLO, OpenBMC: anything
//! Redfish) read by a collector (roadmap O.1): which computer it manages and
//! whether that is on, the controller's own model and firmware, and the
//! health of the parts it watches (drives, volumes, RAID controllers, fans,
//! temperatures, power supplies).
//!
//! The walk is the agent's own BMC poller's (`features::bmc::walk`), so a
//! part has the same key whether this host's agent reads its own controller
//! or a collector reads it from across the network. Read-only: only GET,
//! with HTTP basic authentication, to the controller's own address and
//! nowhere a document points elsewhere.
//!
//! Who the computer is goes as `features::system_id`'s hashes of its UUID
//! and serial number, never the values; a drive's serial number only while
//! the workspace takes device names.

use serde::Serialize;
use serde_json::Value;

use super::{https, pinning, Failure};
use crate::features::bmc::{self, HardwareComponent, Health};

/// `REDFISH_MAX_SYSTEMS` in the protocol.
pub const MAX_SYSTEMS: usize = 8;
/// `REDFISH_MAX_ATTRIBUTES`.
const MAX_ATTRIBUTES: usize = 16;
/// `PROXMOX_NAME_MAX`: a model, a manufacturer, a state.
const NAME_MAX: usize = 128;
/// A component's key and name.
const KEY_MAX: usize = 256;
const ATTRIBUTE_MAX: usize = 512;

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Controller {
    pub model: Option<String>,
    pub firmware: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct System {
    pub key: String,
    pub ids: Vec<String>,
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    pub power_state: Option<&'static str>,
    pub health: Health,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Component {
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub key: String,
    pub name: String,
    pub health: Health,
    pub state: Option<String>,
    pub failure_predicted: bool,
    pub attributes: serde_json::Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Report {
    pub controller: Option<Controller>,
    pub systems: Vec<System>,
    pub components: Vec<Component>,
}

/// Cut to `max` characters, as the platform counts them.
fn cut(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

fn cut_opt(text: Option<String>, max: usize) -> Option<String> {
    text.map(|t| cut(&t, max)).filter(|t| !t.is_empty())
}

/// Only what the protocol takes: numbers, booleans and short text; a null,
/// a list or an object the controller put there is left out.
fn plain_attributes(attributes: serde_json::Map<String, Value>) -> serde_json::Map<String, Value> {
    attributes
        .into_iter()
        .filter_map(|(key, value)| match value {
            Value::Bool(_) => Some((key, value)),
            Value::Number(ref n) if n.as_f64().is_some_and(f64::is_finite) => Some((key, value)),
            Value::String(text) => Some((key, Value::String(cut(&text, ATTRIBUTE_MAX)))),
            _ => None,
        })
        .take(MAX_ATTRIBUTES)
        .collect()
}

fn component(part: HardwareComponent) -> Option<Component> {
    let key_ok = !part.component_key.is_empty() && part.component_key.chars().count() <= KEY_MAX;
    key_ok.then(|| Component {
        kind: part.component_type,
        name: cut(&part.name, KEY_MAX),
        key: part.component_key,
        health: part.health,
        state: cut_opt(part.state, NAME_MAX),
        failure_predicted: part.failure_predicted,
        attributes: plain_attributes(part.attributes),
    })
}

/// The walk as the protocol carries it: each part once (by its type and
/// key), each text within its bounds.
pub fn report_of(walk: bmc::Walk) -> Report {
    let mut seen = std::collections::BTreeSet::new();
    Report {
        controller: walk.controller.map(|c| Controller {
            model: cut_opt(c.model, NAME_MAX),
            firmware: cut_opt(c.firmware, NAME_MAX),
        }),
        systems: walk
            .systems
            .into_iter()
            .filter(|s| !s.key.is_empty() && s.key.chars().count() <= KEY_MAX)
            .take(MAX_SYSTEMS)
            .map(|s| System {
                key: s.key,
                ids: s.ids,
                manufacturer: cut_opt(s.manufacturer, NAME_MAX),
                model: cut_opt(s.model, NAME_MAX),
                power_state: s.power_state,
                health: s.health,
            })
            .collect(),
        components: walk
            .components
            .into_iter()
            .filter_map(component)
            .filter(|c| seen.insert((c.kind, c.key.clone())))
            .collect(),
    }
}

pub struct HttpApi {
    base: reqwest::Url,
    auth: https::Auth,
    https: https::Client,
}

impl HttpApi {
    pub fn new(
        url: &str,
        user: &str,
        password: &str,
        fingerprint: Option<pinning::Fingerprint>,
    ) -> Result<Self, Failure> {
        Ok(Self {
            base: reqwest::Url::parse(url).map_err(|_| Failure::Invalid)?,
            auth: https::Auth::Basic {
                user: user.to_string(),
                password: password.to_string(),
            },
            https: https::Client::new("redfish", fingerprint)?,
        })
    }

    fn get(&self, path: &str) -> Result<Value, Failure> {
        // A path a document gave that leads off the controller is never
        // followed: the request would carry its credentials.
        let url = bmc::resolve_on(&self.base, path).ok_or(Failure::Invalid)?;
        self.https.get(url.as_str(), &self.auth)
    }
}

/// What the account it reads with may do there (`bmc::account_rights`).
pub fn rights(api: &HttpApi, user: &str) -> bmc::Rights {
    let mut fetch = |path: &str| api.get(path);
    bmc::account_rights(&mut fetch, user)
}

/// Read a controller now. `names`: whether the workspace takes device names,
/// which a drive's serial number is treated as.
pub fn read(api: &HttpApi, names: bool) -> Result<Report, Failure> {
    let mut fetch = |path: &str| api.get(path);
    bmc::walk(&mut fetch, names, true).map(report_of)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::HashMap;

    /// A Dell iDRAC 9's tree, cut to what the walk reads. Written from the
    /// DMTF schema and Dell's Redfish guide, not taken from a controller.
    fn idrac() -> HashMap<&'static str, Value> {
        HashMap::from([
            (
                "/redfish/v1/Systems",
                json!({"Members": [{"@odata.id": "/redfish/v1/Systems/System.Embedded.1"}]}),
            ),
            (
                "/redfish/v1/Systems/System.Embedded.1",
                json!({
                    "Id": "System.Embedded.1",
                    "Name": "System",
                    "Manufacturer": "Dell Inc.",
                    "Model": "PowerEdge R650",
                    "PowerState": "On",
                    "UUID": "4c4c4544-0042-3510-8051-b4c04f4d4e32",
                    "SerialNumber": "7BQ5NM2",
                    "Status": {"Health": "Warning", "State": "Enabled"},
                    "Storage": {"@odata.id": "/redfish/v1/Systems/System.Embedded.1/Storage"}
                }),
            ),
            (
                "/redfish/v1/Systems/System.Embedded.1/Storage",
                json!({"Members": [{"@odata.id": "/redfish/v1/Systems/System.Embedded.1/Storage/RAID.Integrated.1-1"}]}),
            ),
            (
                "/redfish/v1/Systems/System.Embedded.1/Storage/RAID.Integrated.1-1",
                json!({
                    "Id": "RAID.Integrated.1-1",
                    "Drives": [
                        {"@odata.id": "/redfish/v1/Systems/System.Embedded.1/Storage/Drives/Disk.Bay.0:Enclosure.Internal.0-1:RAID.Integrated.1-1"},
                        {"@odata.id": "https://elsewhere.example/steal"}
                    ]
                }),
            ),
            (
                "/redfish/v1/Systems/System.Embedded.1/Storage/Drives/Disk.Bay.0:Enclosure.Internal.0-1:RAID.Integrated.1-1",
                json!({
                    "Id": "Disk.Bay.0:Enclosure.Internal.0-1:RAID.Integrated.1-1",
                    "Name": "Physical Disk 0:1:0",
                    "Model": "MZ7KH480HAHQ0D3",
                    "SerialNumber": "S47MNA0N123456",
                    "MediaType": "SSD",
                    "CapacityBytes": 479559942144u64,
                    "PredictedMediaLifeLeftPercent": 3,
                    "FailurePredicted": true,
                    "Status": {"Health": "OK", "State": "Enabled"},
                    "Location": [{"Info": "Bay 0"}]
                }),
            ),
            (
                "/redfish/v1/Chassis",
                json!({"Members": [{"@odata.id": "/redfish/v1/Chassis/System.Embedded.1"}]}),
            ),
            (
                "/redfish/v1/Chassis/System.Embedded.1",
                json!({
                    "Id": "System.Embedded.1",
                    "Thermal": {"@odata.id": "/redfish/v1/Chassis/System.Embedded.1/Thermal"},
                    "Power": {"@odata.id": "/redfish/v1/Chassis/System.Embedded.1/Power"}
                }),
            ),
            (
                "/redfish/v1/Chassis/System.Embedded.1/Power",
                json!({"PowerSupplies": [
                    {"MemberId": "PSU.Slot.1", "Name": "PS1 Status", "Model": "PWR SPLY,800W,RDNT,LTON", "LineInputVoltage": 230, "LastPowerOutputWatts": 212, "Status": {"Health": "OK", "State": "Enabled"}},
                    {"MemberId": "PSU.Slot.2", "Name": "PS2 Status", "Status": {"State": "Absent"}}
                ]}),
            ),
            (
                "/redfish/v1/Chassis/System.Embedded.1/Thermal",
                json!({"Fans": [
                    {"MemberId": "Fan.Embedded.3A", "Name": "System Board Fan3A", "Reading": 0, "ReadingUnits": "RPM", "Status": {"Health": "Critical", "State": "Enabled"}},
                    {"MemberId": "Fan.Embedded.3A", "Name": "The same fan listed twice", "Status": {"Health": "OK"}}
                ]}),
            ),
            (
                "/redfish/v1/Managers",
                json!({"Members": [{"@odata.id": "/redfish/v1/Managers/iDRAC.Embedded.1"}]}),
            ),
            (
                "/redfish/v1/Managers/iDRAC.Embedded.1",
                json!({"Model": "14G Monolithic", "FirmwareVersion": "7.00.00.171"}),
            ),
        ])
    }

    fn walk_of(
        tree: &HashMap<&'static str, Value>,
        names: bool,
    ) -> (Result<Report, Failure>, Vec<String>) {
        let mut asked = Vec::new();
        let mut fetch = |path: &str| {
            asked.push(path.to_string());
            if !path.starts_with('/') {
                return Err(Failure::Invalid);
            }
            tree.get(path).cloned().ok_or(Failure::Status)
        };
        let report = bmc::walk(&mut fetch, names, true).map(report_of);
        (report, asked)
    }

    #[test]
    fn reads_who_the_computer_is_and_how_its_parts_are() {
        let (report, _) = walk_of(&idrac(), false);
        let report = report.unwrap();
        assert_eq!(
            report.controller,
            Some(Controller {
                model: Some("14G Monolithic".into()),
                firmware: Some("7.00.00.171".into())
            })
        );
        let system = &report.systems[0];
        assert_eq!(system.key, "System.Embedded.1");
        assert_eq!(system.power_state, Some("on"));
        assert_eq!(system.health, Health::Warning);
        // The fixture's machine: the same hashes the host's own agent sends.
        assert_eq!(
            system.ids,
            crate::features::system_id::ids(
                Some("4C4C4544-0042-3510-8051-B4C04F4D4E32"),
                Some("7bq5nm2")
            )
        );
        let kinds: Vec<(&str, &str)> = report
            .components
            .iter()
            .map(|c| (c.kind, c.key.as_str()))
            .collect();
        assert_eq!(
            kinds,
            [
                ("system", "system/System.Embedded.1"),
                (
                    "drive",
                    "Disk.Bay.0:Enclosure.Internal.0-1:RAID.Integrated.1-1"
                ),
                ("fan", "System.Embedded.1/fan/Fan.Embedded.3A"),
                ("psu", "System.Embedded.1/psu/PSU.Slot.1"),
            ],
            "the fan listed twice is reported once, the absent supply not at all"
        );
        let drive = &report.components[1];
        assert!(drive.failure_predicted);
        assert!(!drive.attributes.contains_key("serial_number"));
    }

    #[test]
    fn a_drive_serial_number_only_with_device_names() {
        let (report, _) = walk_of(&idrac(), true);
        let drive = &report.unwrap().components[1];
        assert_eq!(drive.attributes["serial_number"], "S47MNA0N123456");
    }

    #[test]
    fn says_why_when_the_controller_refuses() {
        let mut fetch = |_: &str| -> Result<Value, Failure> { Err(Failure::Auth) };
        assert_eq!(
            bmc::walk(&mut fetch, false, true)
                .map(report_of)
                .unwrap_err(),
            Failure::Auth
        );
    }

    #[test]
    fn writes_the_protocol_s_shape() {
        let (report, _) = walk_of(&idrac(), false);
        let json = serde_json::to_value(report.unwrap()).unwrap();
        assert_eq!(json["systems"][0]["powerState"], "on");
        assert_eq!(json["systems"][0]["health"], "WARNING");
        assert_eq!(json["components"][2]["type"], "fan");
        assert_eq!(json["components"][2]["failurePredicted"], false);
        assert_eq!(json["components"][2]["attributes"]["reading"], 0);
    }

    #[test]
    fn writes_the_report_the_shared_fixture_holds() {
        let fixtures: Value =
            serde_json::from_str(protocol_fixture!("integration-reports.json")).unwrap();
        let case = fixtures["valid"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["upload"]["integrations"][0]["name"] == "r650-idrac")
            .expect("the iDRAC fixture");
        let (report, _) = walk_of(&idrac(), false);
        assert_eq!(
            serde_json::to_value(report.unwrap()).unwrap(),
            case["upload"]["integrations"][0]["redfish"]
        );
    }

    #[test]
    fn keeps_only_plain_attributes_within_bounds() {
        let mut attributes = serde_json::Map::new();
        attributes.insert("model".into(), json!("x".repeat(600)));
        attributes.insert("nothing".into(), Value::Null);
        attributes.insert("location".into(), json!({"bay": 1}));
        attributes.insert("capacity_bytes".into(), json!(480));
        let plain = plain_attributes(attributes);
        assert_eq!(plain.len(), 2);
        assert_eq!(plain["model"].as_str().unwrap().len(), ATTRIBUTE_MAX);
    }
}
