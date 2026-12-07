//! A switch's interfaces as series (roadmap N.1, docs/roadmap/metrics.md
//! §9): read every minute by the collector, apart from the five-minute
//! report, and posted as one upload per switch with `integration` naming it.
//!
//! Rates are worked out here, between two readings a minute apart, so the
//! platform never sees a counter. `sysUpTime` is read first: when it went
//! back, the switch restarted, its counters started again and no rate is
//! sent that minute. A 64-bit counter (`ifHCInOctets`) that went back was
//! reset and gives no rate; a 32-bit one (the octets where the 64-bit are
//! missing, and every error and discard counter) is taken to have wrapped
//! once. IF-MIB warns that a fast port's 32-bit octets wrap in seconds, so
//! a port that has only those reads low past about 500 Mbit/s.
//!
//! Built from IF-MIB (RFC 2863); the tables in the tests are written from it,
//! not walked off a switch.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{Duration, Instant};

use super::snmp::ber::Value;
use super::snmp::VarBind;
use super::switch::{
    by_index, text, Mib, IF_DESCR, IF_HIGH_SPEED, IF_NAME, IF_OPER_STATUS, IF_TYPE,
    IF_TYPE_LOOPBACK,
};
use super::Failure;
use crate::features::series::{
    Series, IF_DISCARDS, IF_ERRORS, IF_RX_BYTES, IF_TX_BYTES, IF_UP, IF_UTILISATION,
    MAX_SWITCH_INTERFACES,
};

const SYS_UPTIME: [u32; 9] = [1, 3, 6, 1, 2, 1, 1, 3, 0];
const IF_IN_OCTETS: [u32; 10] = [1, 3, 6, 1, 2, 1, 2, 2, 1, 10];
const IF_IN_DISCARDS: [u32; 10] = [1, 3, 6, 1, 2, 1, 2, 2, 1, 13];
const IF_IN_ERRORS: [u32; 10] = [1, 3, 6, 1, 2, 1, 2, 2, 1, 14];
const IF_OUT_OCTETS: [u32; 10] = [1, 3, 6, 1, 2, 1, 2, 2, 1, 16];
const IF_OUT_DISCARDS: [u32; 10] = [1, 3, 6, 1, 2, 1, 2, 2, 1, 19];
const IF_OUT_ERRORS: [u32; 10] = [1, 3, 6, 1, 2, 1, 2, 2, 1, 20];
const IF_HC_IN_OCTETS: [u32; 11] = [1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 6];
const IF_HC_OUT_OCTETS: [u32; 11] = [1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 10];

/// Rows of one column read at most: the five-minute report's bound.
const MAX_ROWS: usize = super::switch::MAX_INTERFACES;
/// A minute's read stops walking after this, so it never runs into the next.
const READ_BUDGET: Duration = Duration::from_secs(30);
/// Two readings further apart than this give no rate: the collector stalled.
const MAX_GAP: Duration = Duration::from_secs(10 * 60);
const WRAP_32: u64 = 1 << 32;

/// One interface's counters, as read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counters {
    pub rx_octets: u64,
    pub tx_octets: u64,
    /// The octets are the 64-bit counters; a 32-bit one may wrap.
    pub wide: bool,
    pub in_errors: Option<u64>,
    pub out_errors: Option<u64>,
    pub in_discards: Option<u64>,
    pub out_discards: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interface {
    pub index: u32,
    /// ifName, else ifDescr: what the five-minute report calls the port.
    pub name: String,
    pub up: bool,
    pub speed_mbps: Option<u32>,
    pub counters: Option<Counters>,
}

/// One minute's read of a switch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reading {
    /// sysUpTime, in hundredths of a second.
    pub uptime: Option<u64>,
    /// At most 64: those up or that have carried traffic first, by ifIndex.
    pub interfaces: Vec<Interface>,
}

fn unsigned(value: &Value) -> Option<u64> {
    match value {
        Value::Unsigned(n) => Some(*n),
        Value::Integer(n) => u64::try_from(*n).ok(),
        _ => None,
    }
}

struct Reader<'a> {
    mib: &'a mut dyn Mib,
    started: Instant,
}

impl Reader<'_> {
    /// A column by ifIndex, or nothing once the budget is spent or the
    /// switch does not have it.
    fn column(&mut self, column: &[u32]) -> Result<BTreeMap<u32, Value>, Failure> {
        if self.started.elapsed() > READ_BUDGET {
            return Ok(BTreeMap::new());
        }
        let rows: Vec<VarBind> = match self.mib.walk(column, MAX_ROWS) {
            Err(Failure::Forbidden | Failure::Status) => Vec::new(),
            other => other?,
        };
        Ok(by_index(&rows, column))
    }
}

/// The switch's interfaces and counters, read once. sysUpTime must answer:
/// that is where an unreachable switch or a refused community shows.
pub fn read(mib: &mut dyn Mib) -> Result<Reading, Failure> {
    let started = Instant::now();
    let uptime = unsigned(&mib.get(&SYS_UPTIME)?);
    let mut r = Reader { mib, started };

    let types = r.column(&IF_TYPE)?;
    let descr = r.column(&IF_DESCR)?;
    let names = r.column(&IF_NAME)?;
    let status = r.column(&IF_OPER_STATUS)?;
    let speed = r.column(&IF_HIGH_SPEED)?;
    let hc_in = r.column(&IF_HC_IN_OCTETS)?;
    let hc_out = r.column(&IF_HC_OUT_OCTETS)?;
    // The 32-bit octets only where the switch has no 64-bit ones.
    let (in_octets, out_octets) = if hc_in.is_empty() || hc_out.is_empty() {
        (r.column(&IF_IN_OCTETS)?, r.column(&IF_OUT_OCTETS)?)
    } else {
        (BTreeMap::new(), BTreeMap::new())
    };
    let in_errors = r.column(&IF_IN_ERRORS)?;
    let out_errors = r.column(&IF_OUT_ERRORS)?;
    let in_discards = r.column(&IF_IN_DISCARDS)?;
    let out_discards = r.column(&IF_OUT_DISCARDS)?;

    let counters_of = |index: &u32| -> Option<Counters> {
        let at = |column: &BTreeMap<u32, Value>| column.get(index).and_then(unsigned);
        let (rx, tx, wide) = match (at(&hc_in), at(&hc_out)) {
            (Some(rx), Some(tx)) => (rx, tx, true),
            _ => (at(&in_octets)?, at(&out_octets)?, false),
        };
        Some(Counters {
            rx_octets: rx,
            tx_octets: tx,
            wide,
            in_errors: at(&in_errors),
            out_errors: at(&out_errors),
            in_discards: at(&in_discards),
            out_discards: at(&out_discards),
        })
    };

    let mut interfaces: Vec<Interface> = descr
        .iter()
        .filter(|(index, _)| types.get(index).and_then(Value::as_int) != Some(IF_TYPE_LOOPBACK))
        .filter_map(|(index, d)| {
            Some(Interface {
                index: *index,
                name: names.get(index).and_then(text).or_else(|| text(d))?,
                up: status.get(index).and_then(Value::as_int) == Some(1),
                speed_mbps: speed
                    .get(index)
                    .and_then(unsigned)
                    .and_then(|s| u32::try_from(s).ok())
                    .filter(|s| *s > 0),
                counters: counters_of(index),
            })
        })
        .collect();
    // The 64 that matter: up, or that ever carried traffic (a port that went
    // down keeps its counters, so its link-down is still sent), by ifIndex.
    interfaces.sort_by_key(|i| (!in_use(i), i.index));
    interfaces.truncate(MAX_SWITCH_INTERFACES);
    Ok(Reading { uptime, interfaces })
}

fn in_use(interface: &Interface) -> bool {
    interface.up
        || interface
            .counters
            .is_some_and(|c| c.rx_octets > 0 || c.tx_octets > 0)
}

/// How much a counter grew; none when it went back, unless it is a 32-bit
/// one that wrapped once.
fn grew(now: u64, before: u64, wide: bool) -> Option<u64> {
    if now >= before {
        Some(now - before)
    } else if !wide && before < WRAP_32 && now < WRAP_32 {
        Some(now + WRAP_32 - before)
    } else {
        None
    }
}

/// The per-second rate of two 32-bit counters added up (in and out).
fn summed(
    now: (Option<u64>, Option<u64>),
    before: (Option<u64>, Option<u64>),
    secs: f64,
) -> Option<f64> {
    let a = grew(now.0?, before.0?, false)?;
    let b = grew(now.1?, before.1?, false)?;
    Some((a + b) as f64 / secs)
}

struct Last {
    at: Instant,
    uptime: Option<u64>,
    counters: HashMap<u32, Counters>,
}

/// Each switch's last reading, for the next minute's rates.
#[derive(Default)]
pub struct Rates {
    last: HashMap<String, Last>,
}

impl Rates {
    /// The minute's series for one switch: every interface's state, and for
    /// one that is up, its rates against the last reading, where there is
    /// one to compare with.
    pub fn series(&mut self, integration: &str, now: Instant, reading: &Reading) -> Vec<Series> {
        let previous = self.last.remove(integration).filter(|last| {
            let restarted = matches!((last.uptime, reading.uptime), (Some(a), Some(b)) if b < a);
            let gap = now.saturating_duration_since(last.at);
            !restarted && !gap.is_zero() && gap <= MAX_GAP
        });
        let mut out = Vec::new();
        for interface in &reading.interfaces {
            let label = || Some(interface.name.clone());
            out.push(Series::new(
                IF_UP,
                label(),
                if interface.up { 1.0 } else { 0.0 },
            ));
            if !interface.up {
                continue;
            }
            let (Some(now_c), Some(last)) = (interface.counters, previous.as_ref()) else {
                continue;
            };
            let Some(before) = last.counters.get(&interface.index) else {
                continue;
            };
            let secs = now.saturating_duration_since(last.at).as_secs_f64();
            let wide = now_c.wide && before.wide;
            let rx = grew(now_c.rx_octets, before.rx_octets, wide).map(|d| d as f64 / secs);
            let tx = grew(now_c.tx_octets, before.tx_octets, wide).map(|d| d as f64 / secs);
            if let (Some(rx), Some(tx)) = (rx, tx) {
                out.push(Series::new(IF_RX_BYTES, label(), rx));
                out.push(Series::new(IF_TX_BYTES, label(), tx));
                if let Some(mbps) = interface.speed_mbps {
                    let busier_bits = rx.max(tx) * 8.0;
                    let percent = busier_bits / (f64::from(mbps) * 1e6) * 100.0;
                    out.push(Series::new(IF_UTILISATION, label(), percent));
                }
            }
            let errors = summed(
                (now_c.in_errors, now_c.out_errors),
                (before.in_errors, before.out_errors),
                secs,
            );
            if let Some(errors) = errors {
                out.push(Series::new(IF_ERRORS, label(), errors));
            }
            let discards = summed(
                (now_c.in_discards, now_c.out_discards),
                (before.in_discards, before.out_discards),
                secs,
            );
            if let Some(discards) = discards {
                out.push(Series::new(IF_DISCARDS, label(), discards));
            }
        }
        self.last.insert(
            integration.to_string(),
            Last {
                at: now,
                uptime: reading.uptime,
                counters: reading
                    .interfaces
                    .iter()
                    .filter_map(|i| Some((i.index, i.counters?)))
                    .collect(),
            },
        );
        out
    }

    /// Forget a switch that is no longer read, or that failed this minute:
    /// its next reading starts again.
    pub fn forget(&mut self, integration: &str) {
        self.last.remove(integration);
    }

    /// Forget every switch but these.
    pub fn keep_only(&mut self, integrations: &HashSet<String>) {
        self.last.retain(|name, _| integrations.contains(name));
    }
}

#[cfg(test)]
mod tests {
    use super::super::snmp::tests::{mib, FakeAgent};
    use super::super::snmp::{Client, Security};
    use super::*;

    // ── Written from IF-MIB, not walked off a switch ──

    fn oid(base: &[u32], index: u32) -> Vec<u32> {
        [base, &[index]].concat()
    }

    fn bytes(s: &str) -> Value {
        Value::Bytes(s.as_bytes().to_vec())
    }

    /// Three ports and a loopback: 1 up at 1 Gbit/s, 2 down that once carried
    /// traffic, 3 down and never used. Octets `rx`/`tx` on port 1.
    fn switch(uptime: u64, rx: u64, tx: u64, errors: u64) -> Vec<(Vec<u32>, Value)> {
        let mut rows = vec![(SYS_UPTIME.to_vec(), Value::Unsigned(uptime))];
        for (index, name, up, used) in [
            (1, "ge-0/0/1", true, true),
            (2, "ge-0/0/2", false, true),
            (3, "ge-0/0/3", false, false),
        ] {
            rows.extend([
                (oid(&IF_TYPE, index), Value::Integer(6)),
                (oid(&IF_DESCR, index), bytes(&format!("Port {index}"))),
                (oid(&IF_NAME, index), bytes(name)),
                (
                    oid(&IF_OPER_STATUS, index),
                    Value::Integer(if up { 1 } else { 2 }),
                ),
                (oid(&IF_HIGH_SPEED, index), Value::Unsigned(1000)),
                (
                    oid(&IF_HC_IN_OCTETS, index),
                    Value::Unsigned(if index == 1 { rx } else { u64::from(used) * 10 }),
                ),
                (
                    oid(&IF_HC_OUT_OCTETS, index),
                    Value::Unsigned(if index == 1 { tx } else { 0 }),
                ),
                (oid(&IF_IN_ERRORS, index), Value::Unsigned(errors)),
                (oid(&IF_OUT_ERRORS, index), Value::Unsigned(1)),
                (oid(&IF_IN_DISCARDS, index), Value::Unsigned(0)),
                (oid(&IF_OUT_DISCARDS, index), Value::Unsigned(0)),
            ]);
        }
        rows.extend([
            (oid(&IF_TYPE, 100), Value::Integer(IF_TYPE_LOOPBACK)),
            (oid(&IF_DESCR, 100), bytes("lo")),
        ]);
        rows
    }

    fn read_rows(rows: &[(Vec<u32>, Value)]) -> Result<Reading, Failure> {
        let entries: Vec<(&[u32], Value)> = rows
            .iter()
            .map(|(o, v)| (o.as_slice(), v.clone()))
            .collect();
        let security = Security::V2c {
            community: "public".into(),
        };
        read(&mut Client::new(
            FakeAgent::v2c(mib(&entries), "public"),
            &security,
        ))
    }

    fn values(series: &[Series]) -> Vec<(&'static str, String, f64)> {
        series
            .iter()
            .map(|s| (s.name.name, s.label.clone().unwrap_or_default(), s.value))
            .collect()
    }

    #[test]
    fn reads_each_port_its_state_speed_and_counters_without_the_loopback() {
        let reading = read_rows(&switch(100, 5_000, 2_000, 3)).unwrap();
        assert_eq!(reading.uptime, Some(100));
        let names: Vec<&str> = reading.interfaces.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["ge-0/0/1", "ge-0/0/2", "ge-0/0/3"]);
        let port = &reading.interfaces[0];
        assert_eq!((port.up, port.speed_mbps), (true, Some(1000)));
        let counters = port.counters.unwrap();
        assert_eq!(
            (counters.rx_octets, counters.tx_octets, counters.wide),
            (5_000, 2_000, true)
        );
        assert_eq!(
            (counters.in_errors, counters.out_errors),
            (Some(3), Some(1))
        );
    }

    #[test]
    fn the_second_minute_has_rates_utilisation_errors_and_each_ports_state() {
        let mut rates = Rates::default();
        let t0 = Instant::now();
        let first = rates.series("core", t0, &read_rows(&switch(100, 0, 0, 0)).unwrap());
        // No rate yet: the states only.
        assert_eq!(
            values(&first),
            [
                ("if.up", "ge-0/0/1".into(), 1.0),
                ("if.up", "ge-0/0/2".into(), 0.0),
                ("if.up", "ge-0/0/3".into(), 0.0),
            ]
        );
        // A minute later: 7.5 GB in at 1 Gbit/s is 125 MB/s, the line full.
        let t1 = t0 + Duration::from_secs(60);
        let second = rates.series(
            "core",
            t1,
            &read_rows(&switch(6100, 7_500_000_000, 750_000_000, 60)).unwrap(),
        );
        assert_eq!(
            values(&second),
            [
                ("if.up", "ge-0/0/1".into(), 1.0),
                ("if.rx_bytes_per_s", "ge-0/0/1".into(), 125_000_000.0),
                ("if.tx_bytes_per_s", "ge-0/0/1".into(), 12_500_000.0),
                ("if.utilisation_percent", "ge-0/0/1".into(), 100.0),
                ("if.errors_per_s", "ge-0/0/1".into(), 1.0),
                ("if.discards_per_s", "ge-0/0/1".into(), 0.0),
                ("if.up", "ge-0/0/2".into(), 0.0),
                ("if.up", "ge-0/0/3".into(), 0.0),
            ]
        );
    }

    #[test]
    fn a_restarted_switch_or_a_long_gap_gives_no_rate_that_minute() {
        let mut rates = Rates::default();
        let t0 = Instant::now();
        rates.series(
            "core",
            t0,
            &read_rows(&switch(100_000, 5_000, 5_000, 0)).unwrap(),
        );
        // sysUpTime went back: the counters started again.
        let restarted = rates.series(
            "core",
            t0 + Duration::from_secs(60),
            &read_rows(&switch(50, 10, 10, 0)).unwrap(),
        );
        assert!(restarted.iter().all(|s| s.name == IF_UP));
        // Fifteen minutes later: too long ago to say what the last minute was.
        let late = rates.series(
            "core",
            t0 + Duration::from_secs(60 + 15 * 60),
            &read_rows(&switch(90_050, 20, 20, 0)).unwrap(),
        );
        assert!(late.iter().all(|s| s.name == IF_UP));
    }

    #[test]
    fn a_32_bit_counter_wraps_once_and_a_64_bit_one_never() {
        assert_eq!(grew(10, WRAP_32 - 10, false), Some(20));
        assert_eq!(grew(10, WRAP_32 - 10, true), None);
        assert_eq!(grew(10, 20, true), None);
        assert_eq!(grew(30, 20, true), Some(10));
    }

    #[test]
    fn falls_back_to_the_32_bit_octets_where_there_are_no_64_bit_ones() {
        let rows: Vec<(Vec<u32>, Value)> = switch(1, 0, 0, 0)
            .into_iter()
            .filter(|(o, _)| !o.starts_with(&IF_HC_IN_OCTETS) && !o.starts_with(&IF_HC_OUT_OCTETS))
            .chain([
                (oid(&IF_IN_OCTETS, 1), Value::Unsigned(400)),
                (oid(&IF_OUT_OCTETS, 1), Value::Unsigned(300)),
            ])
            .collect();
        let counters = read_rows(&rows).unwrap().interfaces[0].counters.unwrap();
        assert_eq!(
            (counters.rx_octets, counters.tx_octets, counters.wide),
            (400, 300, false)
        );
    }

    #[test]
    fn keeps_64_interfaces_those_in_use_first() {
        let mut rows = vec![(SYS_UPTIME.to_vec(), Value::Unsigned(1))];
        for index in 1..=100u32 {
            rows.extend([
                (oid(&IF_TYPE, index), Value::Integer(6)),
                (oid(&IF_DESCR, index), bytes(&format!("port {index}"))),
                // Only the last ten are up.
                (
                    oid(&IF_OPER_STATUS, index),
                    Value::Integer(if index > 90 { 1 } else { 2 }),
                ),
            ]);
        }
        let reading = read_rows(&rows).unwrap();
        assert_eq!(reading.interfaces.len(), MAX_SWITCH_INTERFACES);
        assert_eq!(reading.interfaces[0].name, "port 91");
        assert_eq!(reading.interfaces[10].name, "port 1");
    }

    #[test]
    fn a_switch_that_does_not_answer_is_a_failure() {
        let security = Security::V2c {
            community: "public".into(),
        };
        let agent = FakeAgent::v2c(mib(&[]), "wrong");
        assert!(read(&mut Client::new(agent, &security)).is_err());
    }
}
