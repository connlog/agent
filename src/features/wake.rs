//! Wake-on-LAN (owner, 2026-12-14): what a host does with the `wake_request`
//! a heartbeat answer carries. One installed agent wakes the other machines
//! on its own networks, with or without an agent of their own.
//!
//! On by default: Wake-on-LAN is switched on per machine, in that machine's
//! firmware, so a host that sends the packet decides nothing (owner,
//! 2026-12-14). Root turns it off with `CONNLOG_ALLOW_WAKE=false`, and the
//! monitor-only lock turns it off with everything else the platform could
//! ask. The agent says which on every heartbeat (`X-Wake`).
//!
//! The agent bounds what it does, whatever it is told. Compiled in, not
//! configuration:
//!
//! - at most 8 targets a request, in the order given; the rest is dropped
//!   unread. A target is an id, a unicast MAC (never broadcast, multicast or
//!   all-zero) and, optionally, a private address to watch;
//! - the packet is the standard magic packet and nothing else: six `ff`
//!   bytes, then the MAC sixteen times, 102 bytes, to UDP port 9 of the
//!   directed broadcast address of each of this host's own IPv4 subnets,
//!   three times a second apart. A plain UDP socket with `SO_BROADCAST`: no
//!   raw socket, no capability. The only thing ConnLog chooses is the MAC;
//!   it reaches no command line, file or URL;
//! - a target already handled is not woken again: its last outcome is sent
//!   once more instead (the platform repeats a request until it has one);
//! - a watched address is asked every 5 s for at most 5 minutes whether the
//!   machine is up: an echo on the unprivileged ping socket, then a
//!   handshake to 22, 80, 443, 445 or 3389 (a refusal is an answer too: the
//!   machine is up). At most 16 watched at once; a public address is never
//!   watched.
//!
//! Routers drop directed broadcasts to other subnets, so only machines on a
//! network this host has an address on can be woken. In a container the
//! packet reaches the LAN only with the host's network (`--network host`).
//!
//! Results are `application/vnd.connlog.wake.v1+json`, pinned by
//! `wake-requests.json` and `wake-results.json`.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::Value;

use super::reachability::{self, Outcome};

pub const CONTENT_TYPE: &str = "application/vnd.connlog.wake.v1+json";
pub const WAKE_PATH: &str = "/api/agents/wake";
pub const FORMAT_VERSION: u8 = 1;

/// `X-Wake` on every heartbeat: whether this host sends wake packets.
pub const WAKE_HEADER: &str = "X-Wake";
pub const WAKE_ENABLED: &str = "enabled";
pub const WAKE_DISABLED: &str = "disabled";
/// The agent.conf key. Unset is on; only `false` turns it off.
pub const CONF_WAKE: &str = "CONNLOG_ALLOW_WAKE";

/// `WAKE_MAX_TARGETS` and the rest in the protocol, held to
/// `wake-limits.json`.
pub const MAX_TARGETS: usize = 8;
pub const MAX_WATCHED: usize = 16;
pub const PORT: u16 = 9;
pub const REPEATS: u32 = 3;
pub const WATCH_EVERY: Duration = Duration::from_secs(5);
pub const WATCH_FOR: Duration = Duration::from_secs(300);
pub const WATCH_PORTS: [u16; 5] = [22, 80, 443, 445, 3389];
const REPEAT_GAP: Duration = Duration::from_secs(1);
/// A LAN answers a handshake in milliseconds; this only bounds a silent one.
const PROBE_TIMEOUT: Duration = Duration::from_millis(300);
const ECHO_TIMEOUT: Duration = Duration::from_secs(1);
/// How long a handled target's outcome is kept to answer a repeat. The
/// platform stops repeating a request after 10 minutes.
const REMEMBER_FOR: Duration = Duration::from_secs(30 * 60);
const MAX_ID_LEN: usize = 64;
const PACKET_LEN: usize = 102;
/// The protocol's ceiling on `ms`: the watch, and a little.
const MAX_MS: u128 = 600_000;

// ── The request ─────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub id: String,
    pub mac: [u8; 6],
    pub address: Option<IpAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WakeRequest {
    pub targets: Vec<Target>,
}

fn valid_id(id: &str) -> bool {
    (1..=MAX_ID_LEN).contains(&id.len())
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// `aa:bb:cc:dd:ee:ff` (or with `-`), any case, as a MAC that can be woken:
/// unicast (the first byte's low bit clear) and not all zero.
pub fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = text.trim().split([':', '-']).collect();
    if parts.len() != 6 {
        return None;
    }
    let mut mac = [0u8; 6];
    for (byte, part) in mac.iter_mut().zip(&parts) {
        if part.len() != 2 {
            return None;
        }
        *byte = u8::from_str_radix(part, 16).ok()?;
    }
    (mac[0] & 1 == 0 && mac != [0; 6]).then_some(mac)
}

fn target_of(value: &Value) -> Option<Target> {
    let id = value.get("id")?.as_str()?;
    if !valid_id(id) {
        return None;
    }
    let mac = parse_mac(value.get("mac")?.as_str()?)?;
    // An address that does not read, or is not private, is not watched;
    // the target is still woken.
    let address = value
        .get("address")
        .and_then(Value::as_str)
        .and_then(|a| a.trim().parse::<IpAddr>().ok())
        .filter(|a| reachability::is_private(a) && !reachability::is_never_probed(a));
    Some(Target {
        id: id.to_owned(),
        mac,
        address,
    })
}

impl WakeRequest {
    /// Read leniently: a request that is not an object with a `targets`
    /// list is none at all; a target that does not read is dropped; the
    /// ninth and later are dropped unread.
    pub fn from_json(value: &Value) -> Option<Self> {
        let targets = value.get("targets")?.as_array()?;
        Some(Self {
            targets: targets
                .iter()
                .take(MAX_TARGETS)
                .filter_map(target_of)
                .collect(),
        })
    }
}

// ── The packet ──────────────────────────────────────────────────────────

/// The magic packet: six `ff`, then the MAC sixteen times.
pub fn magic_packet(mac: &[u8; 6]) -> [u8; PACKET_LEN] {
    let mut packet = [0xffu8; PACKET_LEN];
    let (copies, rest) = packet[6..].as_chunks_mut::<6>();
    debug_assert!(rest.is_empty());
    copies.fill(*mac);
    packet
}

/// The directed broadcast address of each subnet, once, in address order.
/// A /31 or /32 has none (RFC 3021), and loopback is never one.
pub fn broadcast_addresses(own: &[(Ipv4Addr, u8)]) -> Vec<Ipv4Addr> {
    let mut out: Vec<Ipv4Addr> = own
        .iter()
        .filter(|(ip, prefix)| *prefix <= 30 && !ip.is_loopback())
        .map(|(ip, prefix)| Ipv4Addr::from(u32::from(*ip) | (u32::MAX >> prefix)))
        .collect();
    out.sort();
    out.dedup();
    out
}

// ── The result ──────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum WakeOutcome {
    /// The packets left. Final when no address is watched.
    Sent,
    /// The watched address answered, `ms` after the first packet.
    Up,
    /// Watched for 5 minutes; nothing answered.
    NoAnswer,
    /// Nothing was sent: see the reason.
    Failed,
}

/// Why a target failed, or why a sent one is not watched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum WakeReason {
    /// This host has no IPv4 subnet to broadcast on.
    NoInterface,
    /// Every send was refused by the kernel.
    SendFailed,
    /// Sent, but 16 addresses are already being watched.
    Busy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WakeResult {
    pub id: String,
    pub outcome: WakeOutcome,
    pub reason: Option<WakeReason>,
    pub ms: Option<u32>,
}

#[derive(Debug, Serialize)]
pub struct WakeResults {
    pub version: u8,
    pub results: Vec<WakeResult>,
}

impl WakeResults {
    pub fn new(results: Vec<WakeResult>) -> Self {
        Self {
            version: FORMAT_VERSION,
            results,
        }
    }

    pub fn to_json(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }
}

fn millis(d: Duration) -> u32 {
    d.as_millis().min(MAX_MS) as u32
}

// ── The host ────────────────────────────────────────────────────────────

/// The host's network, so the tests can stand in for it.
pub trait WakeHost: Send + Sync {
    fn own_addresses(&self) -> Vec<(Ipv4Addr, u8)>;
    fn send(&self, to: Ipv4Addr, packet: &[u8]) -> io::Result<()>;
    /// Whether anything at `address` answers now.
    fn answers(&self, address: IpAddr) -> bool;
    fn pause(&self, d: Duration);
}

pub struct SystemHost;

impl WakeHost for SystemHost {
    fn own_addresses(&self) -> Vec<(Ipv4Addr, u8)> {
        super::sweep::own_addresses()
    }

    fn send(&self, to: Ipv4Addr, packet: &[u8]) -> io::Result<()> {
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        socket.set_broadcast(true)?;
        socket.send_to(packet, (to, PORT)).map(|_| ())
    }

    fn answers(&self, address: IpAddr) -> bool {
        if reachability::icmp_echo(address, ECHO_TIMEOUT).outcome == Outcome::Open {
            return true;
        }
        WATCH_PORTS.iter().any(|port| {
            use reachability::Prober;
            matches!(
                reachability::SystemProber
                    .tcp(SocketAddr::new(address, *port), PROBE_TIMEOUT)
                    .outcome,
                Outcome::Open | Outcome::Refused
            )
        })
    }

    fn pause(&self, d: Duration) {
        std::thread::sleep(d);
    }
}

/// Send one target's packets: every broadcast address, `REPEATS` times. The
/// outcome is `Sent` when at least one send went out.
pub fn send(target: &Target, host: &dyn WakeHost) -> Result<(), WakeReason> {
    let to = broadcast_addresses(&host.own_addresses());
    if to.is_empty() {
        return Err(WakeReason::NoInterface);
    }
    let packet = magic_packet(&target.mac);
    let mut any = false;
    for round in 0..REPEATS {
        if round > 0 {
            host.pause(REPEAT_GAP);
        }
        for address in &to {
            match host.send(*address, &packet) {
                Ok(()) => any = true,
                Err(e) => log::debug!("Wake packet to {address} failed: {e}"),
            }
        }
    }
    if any {
        Ok(())
    } else {
        Err(WakeReason::SendFailed)
    }
}

// ── What the platform has been told ─────────────────────────────────────

/// Each handled target's latest outcome, by id, so a repeated request is
/// answered from here rather than woken twice.
#[derive(Default)]
pub struct Handled {
    by_id: HashMap<String, (WakeResult, Instant)>,
}

impl Handled {
    pub fn get(&self, id: &str) -> Option<WakeResult> {
        self.by_id.get(id).map(|(result, _)| result.clone())
    }

    /// Record `result`, keeping when the target was first handled.
    pub fn record(&mut self, result: WakeResult, now: Instant) {
        let first = self.by_id.get(&result.id).map_or(now, |(_, at)| *at);
        self.by_id.insert(result.id.clone(), (result, first));
    }

    pub fn forget_older_than(&mut self, now: Instant) {
        self.by_id
            .retain(|_, (_, at)| now.saturating_duration_since(*at) < REMEMBER_FOR);
    }
}

/// An address being watched for its machine to come up.
#[derive(Debug, Clone)]
pub struct Watch {
    pub id: String,
    pub address: IpAddr,
    pub sent_at: Instant,
    pub next_at: Instant,
}

/// One request handled: each target sent (or answered from `handled`), and
/// the addresses to watch. `watching` is how many are watched already.
pub fn handle(
    request: &WakeRequest,
    host: &dyn WakeHost,
    handled: &mut Handled,
    watching: usize,
    now: Instant,
) -> (Vec<WakeResult>, Vec<Watch>) {
    let mut results = Vec::new();
    let mut watches = Vec::new();
    for target in &request.targets {
        if let Some(previous) = handled.get(&target.id) {
            results.push(previous);
            continue;
        }
        let result = match send(target, host) {
            Err(reason) => WakeResult {
                id: target.id.clone(),
                outcome: WakeOutcome::Failed,
                reason: Some(reason),
                ms: None,
            },
            Ok(()) => {
                let busy = watching + watches.len() >= MAX_WATCHED;
                if let (Some(address), false) = (target.address, busy) {
                    watches.push(Watch {
                        id: target.id.clone(),
                        address,
                        sent_at: now,
                        next_at: now + WATCH_EVERY,
                    });
                }
                WakeResult {
                    id: target.id.clone(),
                    outcome: WakeOutcome::Sent,
                    reason: (busy && target.address.is_some()).then_some(WakeReason::Busy),
                    ms: None,
                }
            }
        };
        handled.record(result.clone(), now);
        results.push(result);
    }
    (results, watches)
}

/// One pass over the watched addresses that are due: those that answer or
/// ran out of time leave the list with a final result.
pub fn watch_pass(watches: &mut Vec<Watch>, host: &dyn WakeHost, now: Instant) -> Vec<WakeResult> {
    let mut finished = Vec::new();
    watches.retain_mut(|watch| {
        if now < watch.next_at {
            return true;
        }
        let elapsed = now.saturating_duration_since(watch.sent_at);
        let outcome = if host.answers(watch.address) {
            WakeOutcome::Up
        } else if elapsed >= WATCH_FOR {
            WakeOutcome::NoAnswer
        } else {
            watch.next_at = now + WATCH_EVERY;
            return true;
        };
        finished.push(WakeResult {
            id: watch.id.clone(),
            outcome,
            reason: None,
            ms: (outcome == WakeOutcome::Up).then(|| millis(elapsed)),
        });
        false
    });
    finished
}

// ── The thread ──────────────────────────────────────────────────────────

const UPLOAD_RETRY_DELAY: Duration = Duration::from_secs(5);

/// The daemon's handle on Wake-on-LAN. Turned off it is inert: no thread,
/// nothing sent, whatever a heartbeat says.
pub struct Wake {
    requests: Option<mpsc::Sender<WakeRequest>>,
}

impl Wake {
    pub fn start(enabled: bool, base_url: String, token: String, stop: Arc<AtomicBool>) -> Self {
        Self::start_with(enabled, base_url, token, stop, Arc::new(SystemHost))
    }

    pub fn start_with(
        enabled: bool,
        base_url: String,
        token: String,
        stop: Arc<AtomicBool>,
        host: Arc<dyn WakeHost>,
    ) -> Self {
        if !enabled {
            log::info!("Wake-on-LAN is off ({CONF_WAKE}=false or monitor only)");
            return Self { requests: None };
        }
        let (tx, rx) = mpsc::channel::<WakeRequest>();
        let handled = Arc::new(Mutex::new(Handled::default()));
        let (watch_tx, watch_rx) = mpsc::channel::<Vec<Watch>>();

        // Sending: never waits on a watch, so a wake leaves at once.
        let send_lane = {
            let (host, handled, stop) =
                (Arc::clone(&host), Arc::clone(&handled), Arc::clone(&stop));
            let (base_url, token) = (base_url.clone(), token.clone());
            let watched = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let watched_by_lane = Arc::clone(&watched);
            let lane = std::thread::Builder::new()
                .name("wake".into())
                .spawn(move || {
                    let Some(client) = client(base_url, token) else {
                        return;
                    };
                    while let Ok(request) = rx.recv() {
                        if stop.load(Ordering::SeqCst) {
                            return;
                        }
                        let now = Instant::now();
                        let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            let mut handled = handled.lock().unwrap_or_else(|e| e.into_inner());
                            handled.forget_older_than(now);
                            handle(
                                &request,
                                host.as_ref(),
                                &mut handled,
                                watched_by_lane.load(Ordering::SeqCst),
                                now,
                            )
                        }));
                        match ran {
                            Ok((results, watches)) => {
                                if !watches.is_empty() {
                                    watched_by_lane.fetch_add(watches.len(), Ordering::SeqCst);
                                    let _ = watch_tx.send(watches);
                                }
                                upload(&client, &WakeResults::new(results), &stop);
                            }
                            Err(_) => log::warn!("Handling a wake request panicked; dropped"),
                        }
                    }
                });
            lane.map(|_| watched)
        };
        let watched = match send_lane {
            Ok(watched) => watched,
            Err(e) => {
                log::warn!("Wake-on-LAN is off: could not start its thread ({e})");
                return Self { requests: None };
            }
        };

        // Watching: a slow or silent address only delays other watches.
        let watch_lane = std::thread::Builder::new()
            .name("wake-watch".into())
            .spawn(move || {
                let Some(client) = client(base_url, token) else {
                    return;
                };
                let mut watches: Vec<Watch> = Vec::new();
                loop {
                    let wait = if watches.is_empty() {
                        Duration::from_secs(3600)
                    } else {
                        WATCH_EVERY
                    };
                    match watch_rx.recv_timeout(wait) {
                        Ok(more) => watches.extend(more),
                        Err(RecvTimeoutError::Timeout) => {}
                        Err(RecvTimeoutError::Disconnected) if watches.is_empty() => return,
                        Err(RecvTimeoutError::Disconnected) => std::thread::sleep(WATCH_EVERY),
                    }
                    if stop.load(Ordering::SeqCst) {
                        return;
                    }
                    let now = Instant::now();
                    let finished = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        watch_pass(&mut watches, host.as_ref(), now)
                    }))
                    .unwrap_or_else(|_| {
                        log::warn!("Watching woken machines panicked; stopped watching them");
                        std::mem::take(&mut watches)
                            .into_iter()
                            .map(|w| WakeResult {
                                id: w.id,
                                outcome: WakeOutcome::NoAnswer,
                                reason: None,
                                ms: None,
                            })
                            .collect()
                    });
                    if finished.is_empty() {
                        continue;
                    }
                    watched.fetch_sub(finished.len(), Ordering::SeqCst);
                    {
                        let mut handled = handled.lock().unwrap_or_else(|e| e.into_inner());
                        for result in &finished {
                            handled.record(result.clone(), now);
                        }
                    }
                    upload(&client, &WakeResults::new(finished), &stop);
                }
            });
        if let Err(e) = watch_lane {
            log::warn!("Woken machines are not watched: could not start the thread ({e})");
        }
        log::info!("Wake-on-LAN is on (to turn it off: sudo connlog-agent config disable-wake)");
        Self { requests: Some(tx) }
    }

    /// A heartbeat's `wake_request`, handed to the sending thread. Never
    /// blocks.
    pub fn on_heartbeat(&self, request: Option<WakeRequest>) {
        if let (Some(request), Some(tx)) = (request, &self.requests) {
            if !request.targets.is_empty() {
                let _ = tx.send(request);
            }
        }
    }
}

fn client(base_url: String, token: String) -> Option<crate::http::ApiClient> {
    crate::http::ApiClient::new(base_url, token)
        .map_err(|e| log::warn!("Wake-on-LAN is off: no HTTP client ({e})"))
        .ok()
}

/// Send the results once; a delivery failure is tried once more. A lost
/// one is not lost for good: the platform repeats the request and the
/// outcome is sent again from `Handled`.
fn upload(client: &crate::http::ApiClient, results: &WakeResults, stop: &AtomicBool) {
    use crate::features::network_map::UploadOutcome;
    let body = results.to_json();
    for attempt in 1..=2 {
        let result = client.upload_network(WAKE_PATH, CONTENT_TYPE, body.clone());
        let retry = attempt == 1 && UploadOutcome::of(&result) == UploadOutcome::Failed;
        match result {
            Ok(_) => return,
            Err(e) if retry => {
                log::warn!("Wake results upload failed, trying once more: {e}");
                if stop.load(Ordering::SeqCst) {
                    return;
                }
                std::thread::sleep(UPLOAD_RETRY_DELAY);
            }
            Err(e) => {
                log::warn!("Wake results upload failed: {e}");
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    const REQUESTS: &str = protocol_fixture!("wake-requests.json");
    const RESULTS: &str = protocol_fixture!("wake-results.json");
    const LIMITS: &str = protocol_fixture!("wake-limits.json");

    /// The agent's half of `wake-requests.json`: it wakes exactly `wakes`,
    /// and watches exactly `watches`.
    #[test]
    fn reads_every_fixture_request_as_the_platform_expects() {
        let all: Vec<Value> = serde_json::from_str(REQUESTS).unwrap();
        for fixture in all {
            let description = fixture["description"].as_str().unwrap();
            let request = WakeRequest::from_json(&fixture["request"]);
            match fixture["wakes"].as_array() {
                None => assert_eq!(request, None, "{description}"),
                Some(wakes) => {
                    let request = request.unwrap();
                    let ids: Vec<&str> = request.targets.iter().map(|t| t.id.as_str()).collect();
                    let want: Vec<&str> = wakes.iter().map(|w| w.as_str().unwrap()).collect();
                    assert_eq!(ids, want, "{description}");
                    let watched: Vec<&str> = request
                        .targets
                        .iter()
                        .filter(|t| t.address.is_some())
                        .map(|t| t.id.as_str())
                        .collect();
                    let want: Vec<&str> = fixture["watches"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|w| w.as_str().unwrap())
                        .collect();
                    assert_eq!(watched, want, "{description}");
                }
            }
        }
    }

    /// What the agent writes reads back as `wake-results.json` says the
    /// platform takes it.
    #[test]
    fn writes_results_in_the_fixture_shape() {
        let all: Vec<Value> = serde_json::from_str(RESULTS).unwrap();
        let accepted: Vec<&Value> = all
            .iter()
            .filter(|f| f["accepted"] == Value::Bool(true))
            .map(|f| &f["upload"])
            .collect();
        let written: Value = serde_json::from_slice(
            &WakeResults::new(vec![
                WakeResult {
                    id: "wk_sent".into(),
                    outcome: WakeOutcome::Sent,
                    reason: None,
                    ms: None,
                },
                WakeResult {
                    id: "wk_up".into(),
                    outcome: WakeOutcome::Up,
                    reason: None,
                    ms: Some(41_200),
                },
                WakeResult {
                    id: "wk_none".into(),
                    outcome: WakeOutcome::NoAnswer,
                    reason: None,
                    ms: None,
                },
                WakeResult {
                    id: "wk_fail".into(),
                    outcome: WakeOutcome::Failed,
                    reason: Some(WakeReason::NoInterface),
                    ms: None,
                },
                WakeResult {
                    id: "wk_busy".into(),
                    outcome: WakeOutcome::Sent,
                    reason: Some(WakeReason::Busy),
                    ms: None,
                },
            ])
            .to_json(),
        )
        .unwrap();
        assert!(
            accepted.contains(&&written),
            "the agent's upload is one the fixture accepts: {written}"
        );
    }

    #[test]
    fn the_limits_are_the_protocols() {
        let limits: Value = serde_json::from_str(LIMITS).unwrap();
        assert_eq!(limits["maxTargets"], MAX_TARGETS);
        assert_eq!(limits["maxWatched"], MAX_WATCHED);
        assert_eq!(limits["port"], PORT);
        assert_eq!(limits["repeats"], REPEATS);
        assert_eq!(limits["watchEveryMs"], WATCH_EVERY.as_millis() as u64);
        assert_eq!(limits["watchForMs"], WATCH_FOR.as_millis() as u64);
        assert_eq!(
            limits["watchPorts"],
            serde_json::to_value(WATCH_PORTS).unwrap()
        );
    }

    #[test]
    fn the_magic_packet_is_six_ff_then_the_mac_sixteen_times() {
        let mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let packet = magic_packet(&mac);
        assert_eq!(packet.len(), 102);
        assert_eq!(&packet[..6], &[0xff; 6]);
        for i in 0..16 {
            assert_eq!(&packet[6 + i * 6..12 + i * 6], &mac, "repeat {i}");
        }
    }

    #[test]
    fn only_a_unicast_mac_can_be_woken() {
        assert_eq!(
            parse_mac("00:11:22:AA:bb:cc"),
            Some([0x00, 0x11, 0x22, 0xaa, 0xbb, 0xcc])
        );
        assert_eq!(
            parse_mac("00-11-22-aa-bb-cc"),
            Some([0x00, 0x11, 0x22, 0xaa, 0xbb, 0xcc])
        );
        for refused in [
            "ff:ff:ff:ff:ff:ff",
            "01:00:5e:00:00:01",
            "00:00:00:00:00:00",
            "00:11:22:33:44",
            "00:11:22:33:44:55:66",
            "0:11:22:33:44:55",
            "zz:11:22:33:44:55",
            "",
        ] {
            assert_eq!(parse_mac(refused), None, "{refused:?}");
        }
    }

    #[test]
    fn broadcasts_on_each_subnet_once_never_on_a_point_to_point_link() {
        let own = [
            (Ipv4Addr::new(192, 168, 1, 20), 24),
            (Ipv4Addr::new(192, 168, 1, 21), 24),
            (Ipv4Addr::new(10, 0, 0, 5), 22),
            (Ipv4Addr::new(100, 64, 0, 1), 31),
            (Ipv4Addr::new(10, 9, 9, 9), 32),
            (Ipv4Addr::new(127, 0, 0, 1), 8),
        ];
        assert_eq!(
            broadcast_addresses(&own),
            vec![
                Ipv4Addr::new(10, 0, 3, 255),
                Ipv4Addr::new(192, 168, 1, 255)
            ]
        );
    }

    /// A network: its subnets, which sends fail, and which addresses answer
    /// after how many asks.
    #[derive(Default)]
    struct Fake {
        own: Vec<(Ipv4Addr, u8)>,
        refuse_sends: bool,
        sent: Mutex<Vec<(Ipv4Addr, Vec<u8>)>>,
        answers_after: HashMap<IpAddr, usize>,
        asked: Mutex<HashMap<IpAddr, usize>>,
    }

    impl WakeHost for Fake {
        fn own_addresses(&self) -> Vec<(Ipv4Addr, u8)> {
            self.own.clone()
        }
        fn send(&self, to: Ipv4Addr, packet: &[u8]) -> io::Result<()> {
            if self.refuse_sends {
                return Err(io::Error::from(io::ErrorKind::PermissionDenied));
            }
            self.sent.lock().unwrap().push((to, packet.to_vec()));
            Ok(())
        }
        fn answers(&self, address: IpAddr) -> bool {
            let mut asked = self.asked.lock().unwrap();
            let n = asked.entry(address).or_default();
            *n += 1;
            self.answers_after
                .get(&address)
                .is_some_and(|after| *n >= *after)
        }
        fn pause(&self, _: Duration) {}
    }

    fn lan() -> Fake {
        Fake {
            own: vec![(Ipv4Addr::new(192, 168, 1, 20), 24)],
            ..Fake::default()
        }
    }

    fn target(id: &str, address: Option<&str>) -> Target {
        Target {
            id: id.into(),
            mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
            address: address.map(|a| a.parse().unwrap()),
        }
    }

    #[test]
    fn sends_three_rounds_to_each_broadcast_address_and_watches_the_address() {
        let host = lan();
        let mut handled = Handled::default();
        let now = Instant::now();
        let request = WakeRequest {
            targets: vec![target("wk_1", Some("192.168.1.50")), target("wk_2", None)],
        };
        let (results, watches) = handle(&request, &host, &mut handled, 0, now);

        assert_eq!(
            results.iter().map(|r| r.outcome).collect::<Vec<_>>(),
            vec![WakeOutcome::Sent, WakeOutcome::Sent]
        );
        let sent = host.sent.lock().unwrap();
        assert_eq!(sent.len(), 2 * REPEATS as usize);
        assert!(sent
            .iter()
            .all(|(to, packet)| *to == Ipv4Addr::new(192, 168, 1, 255)
                && packet.as_slice() == magic_packet(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55])));
        assert_eq!(watches.len(), 1);
        assert_eq!(watches[0].id, "wk_1");
    }

    #[test]
    fn a_repeated_target_is_answered_from_memory_not_woken_twice() {
        let host = lan();
        let mut handled = Handled::default();
        let now = Instant::now();
        let request = WakeRequest {
            targets: vec![target("wk_1", None)],
        };
        handle(&request, &host, &mut handled, 0, now);
        let (again, watches) = handle(&request, &host, &mut handled, 0, now);
        assert_eq!(again[0].outcome, WakeOutcome::Sent);
        assert!(watches.is_empty());
        assert_eq!(host.sent.lock().unwrap().len(), REPEATS as usize);

        // Once its watch ended, the repeat says how.
        handled.record(
            WakeResult {
                id: "wk_1".into(),
                outcome: WakeOutcome::Up,
                reason: None,
                ms: Some(30_000),
            },
            now,
        );
        let (again, _) = handle(&request, &host, &mut handled, 0, now);
        assert_eq!(again[0].outcome, WakeOutcome::Up);

        // Forgotten after half an hour: a new click wakes again.
        handled.forget_older_than(now + REMEMBER_FOR);
        assert_eq!(handled.get("wk_1"), None);
    }

    #[test]
    fn without_a_subnet_or_a_working_socket_nothing_is_sent() {
        let mut handled = Handled::default();
        let request = WakeRequest {
            targets: vec![target("wk_1", Some("192.168.1.50"))],
        };
        let (results, watches) =
            handle(&request, &Fake::default(), &mut handled, 0, Instant::now());
        assert_eq!(results[0].outcome, WakeOutcome::Failed);
        assert_eq!(results[0].reason, Some(WakeReason::NoInterface));
        assert!(watches.is_empty());

        let refusing = Fake {
            refuse_sends: true,
            ..lan()
        };
        let request = WakeRequest {
            targets: vec![target("wk_2", None)],
        };
        let (results, _) = handle(&request, &refusing, &mut handled, 0, Instant::now());
        assert_eq!(results[0].reason, Some(WakeReason::SendFailed));
    }

    #[test]
    fn past_sixteen_watched_a_wake_is_sent_but_not_watched() {
        let host = lan();
        let mut handled = Handled::default();
        let request = WakeRequest {
            targets: vec![target("wk_1", Some("192.168.1.50"))],
        };
        let (results, watches) = handle(&request, &host, &mut handled, MAX_WATCHED, Instant::now());
        assert_eq!(results[0].outcome, WakeOutcome::Sent);
        assert_eq!(results[0].reason, Some(WakeReason::Busy));
        assert!(watches.is_empty());
    }

    #[test]
    fn a_watch_ends_when_the_machine_answers_or_after_five_minutes() {
        let up: IpAddr = "192.168.1.50".parse().unwrap();
        let silent: IpAddr = "192.168.1.51".parse().unwrap();
        let host = Fake {
            answers_after: HashMap::from([(up, 3)]),
            ..lan()
        };
        let start = Instant::now();
        let mut watches = vec![
            Watch {
                id: "wk_up".into(),
                address: up,
                sent_at: start,
                next_at: start + WATCH_EVERY,
            },
            Watch {
                id: "wk_silent".into(),
                address: silent,
                sent_at: start,
                next_at: start + WATCH_EVERY,
            },
        ];
        // Not due yet: nobody is asked.
        assert!(watch_pass(&mut watches, &host, start).is_empty());
        assert!(host.asked.lock().unwrap().is_empty());

        let mut finished = Vec::new();
        let mut now = start;
        while !watches.is_empty() {
            now += WATCH_EVERY;
            finished.extend(watch_pass(&mut watches, &host, now));
        }
        assert_eq!(finished[0].id, "wk_up");
        assert_eq!(finished[0].outcome, WakeOutcome::Up);
        assert_eq!(finished[0].ms, Some(15_000));
        assert_eq!(finished[1].id, "wk_silent");
        assert_eq!(finished[1].outcome, WakeOutcome::NoAnswer);
        assert_eq!(now - start, WATCH_FOR);
    }
}
