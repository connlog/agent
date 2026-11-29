//! Network throughput and errors per interface (M.3), from `/proc/net/dev`:
//! bytes and errors a second, received and sent, from the counters' change
//! since the last minute. Readable without privilege.

use std::collections::HashMap;
use std::time::Instant;

use super::{
    rate, Series, Source, Toggles, MAX_INTERFACES, NET_RX_BYTES, NET_RX_ERRORS, NET_TX_BYTES,
    NET_TX_ERRORS,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Counters {
    rx_bytes: u64,
    rx_errors: u64,
    tx_bytes: u64,
    tx_errors: u64,
}

impl Counters {
    fn traffic(&self) -> u64 {
        self.rx_bytes.saturating_add(self.tx_bytes)
    }
}

/// Interfaces left out (docs/roadmap/metrics.md): loopback, containers'
/// veth pairs, the bridges Docker and libvirt make, and what Proxmox VE
/// makes for each guest: a VM's `tap*` and its firewall's `fwbr*`, `fwpr*`
/// and `fwln*` (a container's are `veth*`). The host's own bridges
/// (`vmbr*`) stay.
pub(super) fn left_out(name: &str) -> bool {
    name == "lo"
        || [
            "veth", "docker", "br-", "virbr", "tap", "fwbr", "fwpr", "fwln",
        ]
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

/// Each interface's counters. A line is `name: rx_bytes rx_packets rx_errs
/// rx_drop rx_fifo rx_frame rx_compressed rx_multicast tx_bytes tx_packets
/// tx_errs ...`; a large counter can follow the colon with no space, and
/// the two header lines have none.
pub(super) fn parse(text: &str) -> Vec<(String, Counters)> {
    text.lines()
        .filter_map(|line| {
            let (name, rest) = line.split_once(':')?;
            let name = name.trim();
            let fields = rest
                .split_whitespace()
                .map(|f| f.parse::<u64>().ok())
                .collect::<Option<Vec<_>>>()?;
            if name.is_empty() || fields.len() < 11 {
                return None;
            }
            Some((
                name.to_string(),
                Counters {
                    rx_bytes: fields[0],
                    rx_errors: fields[2],
                    tx_bytes: fields[8],
                    tx_errors: fields[10],
                },
            ))
        })
        .collect()
}

/// The source: the last reading, so the next one gives rates.
#[derive(Default)]
pub(super) struct Net {
    last: Option<(Instant, HashMap<String, Counters>)>,
}

impl Net {
    /// The series for one reading of `/proc/net/dev` taken at `now`: the
    /// `MAX_INTERFACES` with the most bytes since boot (a set that holds
    /// still from minute to minute), each with a previous reading.
    pub(super) fn sample_text(&mut self, text: &str, now: Instant, out: &mut Vec<Series>) {
        let mut interfaces: Vec<(String, Counters)> = parse(text)
            .into_iter()
            .filter(|(name, _)| !left_out(name))
            .collect();
        interfaces.sort_by(|(a, ca), (b, cb)| cb.traffic().cmp(&ca.traffic()).then(a.cmp(b)));
        if let Some((then, before)) = &self.last {
            let secs = now.saturating_duration_since(*then).as_secs_f64();
            for (name, c) in interfaces.iter().take(MAX_INTERFACES) {
                let Some(b) = before.get(name) else {
                    continue;
                };
                for (series, now_value, before_value) in [
                    (NET_RX_BYTES, c.rx_bytes, b.rx_bytes),
                    (NET_TX_BYTES, c.tx_bytes, b.tx_bytes),
                    (NET_RX_ERRORS, c.rx_errors, b.rx_errors),
                    (NET_TX_ERRORS, c.tx_errors, b.tx_errors),
                ] {
                    if let Some(value) = rate(now_value, before_value, secs) {
                        out.push(Series::new(series, Some(name.clone()), value));
                    }
                }
            }
        }
        // Every interface, so one that climbs into the busiest has its rate.
        self.last = Some((now, interfaces.into_iter().collect()));
    }
}

impl Source for Net {
    fn label(&self) -> &'static str {
        "/proc/net/dev"
    }

    fn sample(&mut self, now: Instant, _toggles: Toggles, out: &mut Vec<Series>) {
        match std::fs::read_to_string("/proc/net/dev") {
            Ok(text) => self.sample_text(&text, now, out),
            Err(_) => self.last = None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const HEADER: &str = "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n";

    fn line(name: &str, rx: u64, rx_errs: u64, tx: u64, tx_errs: u64) -> String {
        format!("{name:>6}: {rx} 10 {rx_errs} 0 0 0 0 0 {tx} 10 {tx_errs} 0 0 0 0 0\n")
    }

    fn value(out: &[Series], name: &str, interface: &str) -> Option<f64> {
        out.iter()
            .find(|s| s.name.name == name && s.label.as_deref() == Some(interface))
            .map(|s| s.value)
    }

    #[test]
    fn reads_each_interface_and_skips_the_headers() {
        let text = format!(
            "{HEADER}    lo: 100 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0\n  eth0:123456789012 5 2 0 0 0 0 0 98765 4 3 0 0 0 0 0\n"
        );
        let read = parse(&text);
        assert_eq!(read.len(), 2);
        assert_eq!(
            read[1],
            (
                "eth0".to_string(),
                Counters {
                    rx_bytes: 123_456_789_012,
                    rx_errors: 2,
                    tx_bytes: 98_765,
                    tx_errors: 3,
                }
            )
        );
        assert!(parse("eth0: 1 2 3\n").is_empty(), "too few fields");
        assert!(parse("eth0: a b c d e f g h i j k\n").is_empty());
    }

    #[test]
    fn loopback_container_and_virtual_bridges_are_left_out() {
        for name in ["lo", "veth1a2b3c", "docker0", "br-0123456789ab", "virbr0"] {
            assert!(left_out(name), "{name}");
        }
        for name in [
            "eth0",
            "ens18",
            "wg0",
            "vmbr0",
            "bond0",
            "enp3s0",
            "tailscale0",
        ] {
            assert!(!left_out(name), "{name}");
        }
    }

    #[test]
    fn proxmox_guest_interfaces_are_left_out_and_its_bridges_kept() {
        // A VM's tap, firewall bridge and veth pair; a container's veth.
        for name in [
            "tap100i0",
            "fwbr100i0",
            "fwpr100p0",
            "fwln100i0",
            "veth101i0",
        ] {
            assert!(left_out(name), "{name}");
        }
        for name in ["vmbr0", "vmbr1", "vmbr0v20", "eno1", "bond0.20"] {
            assert!(!left_out(name), "{name}");
        }
    }

    #[test]
    fn rates_come_from_the_change_since_the_last_minute() {
        let start = Instant::now();
        let mut net = Net::default();
        let mut out = Vec::new();
        net.sample_text(
            &format!(
                "{HEADER}{}{}",
                line("eth0", 1_000, 0, 500, 0),
                line("docker0", 9, 0, 9, 0)
            ),
            start,
            &mut out,
        );
        assert!(out.is_empty(), "no rates from a first reading");

        net.sample_text(
            &format!(
                "{HEADER}{}{}{}",
                line("eth0", 61_000, 6, 3_500, 0),
                line("docker0", 9_999, 0, 9_999, 0),
                line("wg0", 1, 0, 1, 0)
            ),
            start + Duration::from_secs(60),
            &mut out,
        );
        assert_eq!(value(&out, "net.rx_bytes_per_s", "eth0"), Some(1_000.0));
        assert_eq!(value(&out, "net.tx_bytes_per_s", "eth0"), Some(50.0));
        assert_eq!(value(&out, "net.rx_errors_per_s", "eth0"), Some(0.1));
        assert_eq!(value(&out, "net.tx_errors_per_s", "eth0"), Some(0.0));
        assert!(out.iter().all(|s| s.label.as_deref() == Some("eth0")));
        assert_eq!(
            out.len(),
            4,
            "docker0 is left out, wg0 has no previous reading"
        );
    }

    #[test]
    fn a_counter_that_went_back_gives_no_rate_that_minute() {
        let start = Instant::now();
        let mut net = Net::default();
        let mut out = Vec::new();
        net.sample_text(&line("eth0", 5_000, 0, 5_000, 0), start, &mut out);
        // Recreated: received bytes started over; sent bytes still grew.
        net.sample_text(
            &line("eth0", 100, 0, 5_600, 0),
            start + Duration::from_secs(60),
            &mut out,
        );
        assert_eq!(value(&out, "net.rx_bytes_per_s", "eth0"), None);
        assert_eq!(value(&out, "net.tx_bytes_per_s", "eth0"), Some(10.0));

        out.clear();
        net.sample_text(
            &line("eth0", 700, 0, 5_600, 0),
            start + Duration::from_secs(120),
            &mut out,
        );
        assert_eq!(value(&out, "net.rx_bytes_per_s", "eth0"), Some(10.0));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reads_this_hosts_interfaces() {
        let mut net = Net::default();
        let mut out = Vec::new();
        let toggles = Toggles {
            memory: true,
            disk: true,
        };
        let start = Instant::now();
        net.sample(start, toggles, &mut out);
        net.sample(start + Duration::from_secs(1), toggles, &mut out);
        for s in &out {
            assert!(s.value >= 0.0 && s.value.is_finite(), "{s:?}");
            assert!(!left_out(s.label.as_deref().unwrap()), "{s:?}");
        }
    }

    #[test]
    fn a_host_with_more_than_8_interfaces_sends_its_8_busiest() {
        let start = Instant::now();
        let reading = |scale: u64| -> String {
            (0..20u64)
                .map(|i| line(&format!("eth{i}"), (i + 1) * 1_000 * scale, 0, 0, 0))
                .collect()
        };
        let mut net = Net::default();
        let mut out = Vec::new();
        net.sample_text(&reading(1), start, &mut out);
        net.sample_text(&reading(2), start + Duration::from_secs(60), &mut out);

        let mut interfaces: Vec<&str> = out.iter().filter_map(|s| s.label.as_deref()).collect();
        interfaces.dedup();
        assert_eq!(MAX_INTERFACES, 8);
        assert_eq!(interfaces.len(), MAX_INTERFACES);
        assert_eq!(interfaces.first(), Some(&"eth19"));
        assert_eq!(interfaces.last(), Some(&"eth12"));
        assert!(!interfaces.contains(&"eth11") && !interfaces.contains(&"eth0"));
    }

    #[test]
    fn a_proxmox_host_sends_its_own_interfaces_not_its_guests() {
        let start = Instant::now();
        // Two uplinks and their bridge, and 30 VMs each moving more than
        // the host: a tap, a firewall bridge and its veth pair apiece.
        let reading = |scale: u64| -> String {
            let mut text = format!(
                "{HEADER}{}{}{}",
                line("eno1", 1_000 * scale, 0, 1_000 * scale, 0),
                line("eno2", 500 * scale, 0, 500 * scale, 0),
                line("vmbr0", 900 * scale, 0, 900 * scale, 0)
            );
            for vm in 100..130u64 {
                let busy = 10_000 * scale;
                for name in [
                    format!("tap{vm}i0"),
                    format!("fwbr{vm}i0"),
                    format!("fwpr{vm}p0"),
                    format!("fwln{vm}i0"),
                ] {
                    text += &line(&name, busy, 0, busy, 0);
                }
            }
            text
        };
        let mut net = Net::default();
        let mut out = Vec::new();
        net.sample_text(&reading(1), start, &mut out);
        net.sample_text(&reading(2), start + Duration::from_secs(60), &mut out);

        let mut interfaces: Vec<&str> = out.iter().filter_map(|s| s.label.as_deref()).collect();
        interfaces.dedup();
        assert_eq!(interfaces, ["eno1", "vmbr0", "eno2"]);
        assert_eq!(out.len(), 3 * 4);
    }
}
