//! Docker containers (roadmap M.8), read from the Docker Engine's socket
//! while agent.conf says so (`CONNLOG_DOCKER=true`, `connlog-agent config
//! set docker=on`). Off by default, and read-only: the agent sends `GET`
//! to three paths of the Engine API and nothing else.
//!
//! The socket answers only root and the `docker` group, and a member of
//! that group can start a privileged container: it is root on the host in
//! all but name. So the agent never puts itself in the group; the host's
//! administrator does, knowing that (`sudo usermod -aG docker
//! connlog-agent`, then a restart), and the setting's text says so before
//! it is turned on. Until then the journal says, once, what is missing.
//!
//! Every minute:
//!
//! - `docker.containers{state}`: how many containers are `running`,
//!   `restarting`, `paused` and `stopped` (created, exited, dead or being
//!   removed), 0 included, so the lines do not break;
//! - for up to `MAX_CONTAINERS` of them, by `container` (its name):
//!   whether it runs (`docker.container_running`), its restarts since the
//!   minute before (`docker.container_restarts`, Docker's own count, which
//!   its restart policy raises), and while it runs its CPU as a percent of
//!   the host's (`docker.container_cpu_percent`) and its memory less the
//!   page cache it can give back (`docker.container_memory_bytes`, what
//!   `docker stats` shows).
//!
//! Which containers: restarting first, then running, then the rest, each by
//! name, so the same ones go every minute and their lines do not break.
//! Every name here goes only within the host's budget (`WITHIN_BUDGET`),
//! before the process counts: a host that sends every interface, mount and
//! device there is room for sends fewer containers, or none.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::Deserialize;

use super::{
    label_fits, Series, Source, Toggles, DOCKER_CONTAINERS, DOCKER_CONTAINER_CPU,
    DOCKER_CONTAINER_MEMORY, DOCKER_CONTAINER_RESTARTS, DOCKER_CONTAINER_RUNNING, MAX_CONTAINERS,
};

/// Where the Docker Engine listens.
pub const SOCKET: &str = "/var/run/docker.sock";
/// The states `docker.containers` counts, as its labels.
pub(super) const STATES: [&str; 4] = ["running", "restarting", "paused", "stopped"];

/// How long one request may take, connecting, writing and reading.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(2);
/// How long one minute's reading may take in all: a daemon before API 1.41
/// ignores `one-shot` and takes a second or two over each container's
/// stats. Past it the rest go without CPU and memory that minute.
const SAMPLE_BUDGET: Duration = Duration::from_secs(15);
/// The most of one answer the agent reads: the list of a few hundred
/// containers, with their labels, fits.
const MAX_ANSWER_BYTES: u64 = 2 * 1024 * 1024;

// ── The Engine API, the little of it read ────────────────────────────────

/// Why a request had no answer the agent could use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Problem {
    /// No socket: Docker is not installed, or not running.
    NoSocket,
    /// The socket refuses the agent's user: not in the `docker` group.
    Refused,
    /// Anything else: a timeout, a status other than 200, an answer that
    /// does not parse.
    Other(String),
}

impl Problem {
    /// What the journal says of it.
    fn words(&self, socket: &Path) -> String {
        match self {
            Self::NoSocket => format!(
                "Docker: no socket at {}; containers are read once Docker runs",
                socket.display()
            ),
            Self::Refused => format!(
                "Docker: {} refuses the agent's user. To let it read containers: \
                 `sudo usermod -aG docker connlog-agent && sudo systemctl restart connlog-agent`. \
                 The docker group can control every container, which makes it root on this host",
                socket.display()
            ),
            Self::Other(e) => format!("Docker: {e}"),
        }
    }
}

/// `GET path` on the socket, over HTTP/1.0 so the Engine closes the
/// connection after its answer and never chunks it: the body of a 200.
pub(super) fn get(socket: &Path, path: &str) -> Result<Vec<u8>, Problem> {
    let mut stream = UnixStream::connect(socket).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => Problem::NoSocket,
        std::io::ErrorKind::PermissionDenied => Problem::Refused,
        _ => Problem::Other(format!("cannot connect to {}: {e}", socket.display())),
    })?;
    let fault = |e: std::io::Error| Problem::Other(format!("GET {path}: {e}"));
    stream
        .set_read_timeout(Some(REQUEST_TIMEOUT))
        .map_err(fault)?;
    stream
        .set_write_timeout(Some(REQUEST_TIMEOUT))
        .map_err(fault)?;
    // One write: `write!` would send the request in pieces, and an engine
    // (or the tests' fake one) that reads it once could answer half of it.
    let request =
        format!("GET {path} HTTP/1.0\r\nHost: docker\r\nUser-Agent: connlog-agent\r\n\r\n");
    stream.write_all(request.as_bytes()).map_err(fault)?;
    let mut answer = Vec::new();
    stream
        .take(MAX_ANSWER_BYTES + 1)
        .read_to_end(&mut answer)
        .map_err(fault)?;
    if answer.len() as u64 > MAX_ANSWER_BYTES {
        return Err(Problem::Other(format!(
            "GET {path}: the answer is too large"
        )));
    }
    body_of(&answer).map_err(|e| Problem::Other(format!("GET {path}: {e}")))
}

/// The body of an HTTP answer whose status is 200.
pub(super) fn body_of(answer: &[u8]) -> Result<Vec<u8>, String> {
    let end = answer
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("no end to the answer's head")?;
    let head = String::from_utf8_lossy(&answer[..end]);
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or_default();
    if status != "200" {
        return Err(format!("status {status}"));
    }
    Ok(answer[end + 4..].to_vec())
}

/// A container as `/containers/json?all=1` lists it.
#[derive(Debug, Clone, Deserialize)]
pub(super) struct Listed {
    #[serde(rename = "Id")]
    pub id: String,
    #[serde(rename = "Names", default)]
    pub names: Vec<String>,
    #[serde(rename = "State", default)]
    pub state: String,
}

impl Listed {
    /// What the console calls it: its name, or, for one whose name is not
    /// a label, the short id `docker ps` shows.
    pub(super) fn label(&self) -> String {
        let name = self
            .names
            .first()
            .map(|n| n.trim_start_matches('/'))
            .unwrap_or_default();
        if label_fits(name) {
            name.to_string()
        } else {
            self.id.chars().take(12).collect()
        }
    }

    /// Its place in `STATES`.
    pub(super) fn state_index(&self) -> usize {
        match self.state.as_str() {
            "running" => 0,
            "restarting" => 1,
            "paused" => 2,
            _ => 3,
        }
    }

    fn running(&self) -> bool {
        self.state == "running"
    }
}

#[derive(Debug, Deserialize)]
struct Inspected {
    #[serde(rename = "RestartCount", default)]
    restart_count: u64,
}

#[derive(Debug, Default, Deserialize)]
struct Stats {
    #[serde(default)]
    cpu_stats: CpuStats,
    #[serde(default)]
    memory_stats: MemoryStats,
}

#[derive(Debug, Default, Deserialize)]
struct CpuStats {
    #[serde(default)]
    cpu_usage: CpuUsage,
    system_cpu_usage: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
struct CpuUsage {
    total_usage: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
struct MemoryStats {
    usage: Option<u64>,
    #[serde(default)]
    stats: HashMap<String, u64>,
}

/// What one running container's stats say.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct Usage {
    /// Its CPU time and the host's, both in nanoseconds since boot.
    pub cpu: Option<(u64, u64)>,
    /// Its memory less the page cache it can give back (`inactive_file`
    /// on cgroup v2, `total_inactive_file` on v1), as `docker stats` does
    /// (the CLI's `calculateMemUsageUnixNoCache`).
    pub memory: Option<u64>,
}

/// `/containers/{id}/stats?stream=false&one-shot=true`'s answer.
pub(super) fn parse_stats(body: &[u8]) -> Option<Usage> {
    let stats: Stats = serde_json::from_slice(body).ok()?;
    let cpu = stats
        .cpu_stats
        .cpu_usage
        .total_usage
        .zip(stats.cpu_stats.system_cpu_usage);
    // cgroup v1 writes both keys, v2 only `inactive_file`; the first that
    // is less than the usage is taken, in the CLI's order.
    let memory = stats.memory_stats.usage.map(|usage| {
        ["total_inactive_file", "inactive_file"]
            .iter()
            .filter_map(|key| stats.memory_stats.stats.get(*key).copied())
            .find(|cache| *cache < usage)
            .map_or(usage, |cache| usage - cache)
    });
    Some(Usage { cpu, memory })
}

/// The containers an upload names, in the order it names them: restarting,
/// then running, then the rest, each by name.
pub(super) fn chosen(mut listed: Vec<Listed>) -> Vec<Listed> {
    let rank = |c: &Listed| match c.state.as_str() {
        "restarting" => 0,
        "running" => 1,
        _ => 2,
    };
    listed.sort_by(|a, b| {
        rank(a)
            .cmp(&rank(b))
            .then_with(|| a.label().cmp(&b.label()))
    });
    listed.truncate(MAX_CONTAINERS);
    listed
}

// ── The source ───────────────────────────────────────────────────────────

/// What a container's previous minute left: its CPU time and the host's,
/// and its restart count.
#[derive(Debug, Clone, Copy, Default)]
struct Before {
    cpu: Option<(u64, u64)>,
    restarts: Option<u64>,
}

/// One named container's reading this minute.
#[derive(Debug, Clone)]
pub(super) struct Reading {
    pub container: Listed,
    pub restarts: Option<u64>,
    pub usage: Option<Usage>,
}

/// The containers source.
pub(super) struct Containers {
    socket: PathBuf,
    /// By container id; only those read this minute are kept.
    before: HashMap<String, Before>,
    /// What the journal last heard: `None` while it works.
    problem: Option<Problem>,
    said_working: bool,
}

impl Containers {
    pub(super) fn new(socket: PathBuf) -> Self {
        Self {
            socket,
            before: HashMap::new(),
            problem: None,
            said_working: false,
        }
    }

    /// One minute's series from the list and the named containers' readings.
    /// Restarts and CPU are told against the minute before, so a
    /// container's first minute sends neither; a count that went back (the
    /// container was recreated) sends neither either.
    pub(super) fn series_of(
        &mut self,
        listed: &[Listed],
        readings: Vec<Reading>,
        out: &mut Vec<Series>,
    ) {
        let mut counts = [0u64; STATES.len()];
        for container in listed {
            counts[container.state_index()] += 1;
        }
        for (state, count) in STATES.iter().zip(counts) {
            out.push(Series::new(
                DOCKER_CONTAINERS,
                Some((*state).to_string()),
                count as f64,
            ));
        }

        let mut before = HashMap::with_capacity(readings.len());
        for reading in readings {
            let label = Some(reading.container.label());
            let was = self
                .before
                .get(&reading.container.id)
                .copied()
                .unwrap_or_default();
            let running = reading.container.running();
            out.push(Series::new(
                DOCKER_CONTAINER_RUNNING,
                label.clone(),
                if running { 1.0 } else { 0.0 },
            ));
            if let Some((now, was)) = reading.restarts.zip(was.restarts) {
                if now >= was {
                    out.push(Series::new(
                        DOCKER_CONTAINER_RESTARTS,
                        label.clone(),
                        (now - was) as f64,
                    ));
                }
            }
            let usage = reading.usage.filter(|_| running);
            let cpu = usage.and_then(|u| u.cpu);
            if let Some(((used, host), (used_was, host_was))) = cpu.zip(was.cpu) {
                if used >= used_was && host > host_was {
                    let share = (used - used_was) as f64 / (host - host_was) as f64;
                    out.push(Series::new(
                        DOCKER_CONTAINER_CPU,
                        label.clone(),
                        (share * 100.0).clamp(0.0, 100.0),
                    ));
                }
            }
            if let Some(memory) = usage.and_then(|u| u.memory) {
                out.push(Series::new(DOCKER_CONTAINER_MEMORY, label, memory as f64));
            }
            before.insert(
                reading.container.id,
                Before {
                    cpu: cpu.or(was.cpu),
                    restarts: reading.restarts.or(was.restarts),
                },
            );
        }
        self.before = before;
    }

    /// The list, and each named container's restart count and, while it
    /// runs, its stats, within `SAMPLE_BUDGET`.
    fn read(&self) -> Result<(Vec<Listed>, Vec<Reading>), Problem> {
        let started = Instant::now();
        let body = get(&self.socket, "/containers/json?all=1")?;
        let listed: Vec<Listed> = serde_json::from_slice(&body)
            .map_err(|e| Problem::Other(format!("the container list does not parse: {e}")))?;
        let mut readings = Vec::new();
        for container in chosen(listed.clone()) {
            // The id is the Engine's own hex; anything else is not asked for.
            if !container.id.bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
            }
            let in_time = started.elapsed() < SAMPLE_BUDGET;
            let restarts = in_time
                .then(|| get(&self.socket, &format!("/containers/{}/json", container.id)).ok())
                .flatten()
                .and_then(|body| serde_json::from_slice::<Inspected>(&body).ok())
                .map(|i| i.restart_count);
            let usage = (in_time && container.running())
                .then(|| {
                    get(
                        &self.socket,
                        &format!(
                            "/containers/{}/stats?stream=false&one-shot=true",
                            container.id
                        ),
                    )
                    .ok()
                })
                .flatten()
                .and_then(|body| parse_stats(&body));
            readings.push(Reading {
                container,
                restarts,
                usage,
            });
        }
        Ok((listed, readings))
    }
}

impl Source for Containers {
    fn label(&self) -> &'static str {
        "the Docker socket"
    }

    fn sample(&mut self, _now: Instant, _toggles: Toggles, out: &mut Vec<Series>) {
        match self.read() {
            Ok((listed, readings)) => {
                if self.problem.take().is_some() || !self.said_working {
                    log::info!("Docker: reading {} containers", listed.len());
                    self.said_working = true;
                }
                self.series_of(&listed, readings, out);
            }
            Err(problem) => {
                if self.problem.as_ref() != Some(&problem) {
                    log::warn!("{}", problem.words(&self.socket));
                    self.problem = Some(problem);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    fn listed(id: &str, name: &str, state: &str) -> Listed {
        Listed {
            id: id.to_string(),
            names: vec![format!("/{name}")],
            state: state.to_string(),
        }
    }

    fn values(out: &[Series], name: super::super::Name) -> Vec<(String, f64)> {
        out.iter()
            .filter(|s| s.name == name)
            .map(|s| (s.label.clone().unwrap_or_default(), s.value))
            .collect()
    }

    #[test]
    fn reads_the_body_of_a_200_only() {
        assert_eq!(
            body_of(b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n[]").unwrap(),
            b"[]"
        );
        assert_eq!(
            body_of(b"HTTP/1.1 404 Not Found\r\n\r\n{}").unwrap_err(),
            "status 404"
        );
        assert!(body_of(b"HTTP/1.0 200 OK\r\n").is_err());
    }

    #[test]
    fn names_a_container_by_its_name_or_its_short_id() {
        assert_eq!(listed("abc", "web-1", "running").label(), "web-1");
        let long = listed(&"a1".repeat(32), &"n".repeat(65), "running");
        assert_eq!(long.label(), "a1a1a1a1a1a1");
    }

    #[test]
    fn reads_cpu_and_memory_less_the_cache_on_either_cgroup() {
        let v2 = br#"{"cpu_stats":{"cpu_usage":{"total_usage":500},"system_cpu_usage":9000},
            "memory_stats":{"usage":1000,"stats":{"inactive_file":300,"anon":700}}}"#;
        assert_eq!(
            parse_stats(v2),
            Some(Usage {
                cpu: Some((500, 9000)),
                memory: Some(700)
            })
        );
        let v1 = br#"{"cpu_stats":{"cpu_usage":{"total_usage":5}},
            "memory_stats":{"usage":1000,"stats":{"total_inactive_file":400,"inactive_file":100}}}"#;
        assert_eq!(
            parse_stats(v1),
            Some(Usage {
                cpu: None,
                memory: Some(600)
            })
        );
        let over = br#"{"memory_stats":{"usage":1000,"stats":{"total_inactive_file":2000}}}"#;
        assert_eq!(parse_stats(over).and_then(|u| u.memory), Some(1000));
        assert_eq!(
            parse_stats(b"{}"),
            Some(Usage {
                cpu: None,
                memory: None
            })
        );
        assert_eq!(parse_stats(b"not json"), None);
    }

    #[test]
    fn names_restarting_then_running_then_the_rest_by_name_at_most_sixteen() {
        let mut all = vec![
            listed("1", "zeta", "running"),
            listed("2", "alpha", "exited"),
            listed("3", "loop", "restarting"),
            listed("4", "beta", "running"),
        ];
        for i in 0..20 {
            all.push(listed(&format!("x{i}"), &format!("old-{i:02}"), "exited"));
        }
        let names: Vec<String> = chosen(all).iter().map(Listed::label).collect();
        assert_eq!(names.len(), MAX_CONTAINERS);
        assert_eq!(&names[..5], ["loop", "beta", "zeta", "alpha", "old-00"]);
    }

    #[test]
    fn counts_by_state_and_tells_restarts_and_cpu_against_the_minute_before() {
        let mut source = Containers::new(PathBuf::from("/nonexistent"));
        let web = listed("aa", "web", "running");
        let job = listed("bb", "job", "exited");
        let all = vec![web.clone(), job.clone(), listed("cc", "x", "created")];
        let reading = |cpu: (u64, u64), restarts: u64| {
            vec![
                Reading {
                    container: web.clone(),
                    restarts: Some(restarts),
                    usage: Some(Usage {
                        cpu: Some(cpu),
                        memory: Some(64),
                    }),
                },
                Reading {
                    container: job.clone(),
                    restarts: Some(0),
                    usage: None,
                },
            ]
        };

        let mut first = Vec::new();
        source.series_of(&all, reading((100, 1_000), 2), &mut first);
        assert_eq!(
            values(&first, DOCKER_CONTAINERS),
            [
                ("running".into(), 1.0),
                ("restarting".into(), 0.0),
                ("paused".into(), 0.0),
                ("stopped".into(), 2.0)
            ]
        );
        assert_eq!(
            values(&first, DOCKER_CONTAINER_RUNNING),
            [("web".into(), 1.0), ("job".into(), 0.0)]
        );
        assert!(values(&first, DOCKER_CONTAINER_RESTARTS).is_empty());
        assert!(values(&first, DOCKER_CONTAINER_CPU).is_empty());
        assert_eq!(
            values(&first, DOCKER_CONTAINER_MEMORY),
            [("web".into(), 64.0)]
        );

        let mut second = Vec::new();
        source.series_of(&all, reading((350, 2_000), 3), &mut second);
        assert_eq!(
            values(&second, DOCKER_CONTAINER_RESTARTS),
            [("web".into(), 1.0), ("job".into(), 0.0)]
        );
        assert_eq!(
            values(&second, DOCKER_CONTAINER_CPU),
            [("web".into(), 25.0)]
        );

        // Recreated: its count went back, so nothing is said of it.
        let mut third = Vec::new();
        source.series_of(&all, reading((10, 3_000), 0), &mut third);
        assert!(!values(&third, DOCKER_CONTAINER_RESTARTS).contains(&("web".into(), 0.0)));
        assert!(values(&third, DOCKER_CONTAINER_CPU).is_empty());
    }

    /// A socket that answers each connection with the next canned answer,
    /// and records what it was asked.
    fn engine(answers: Vec<&'static str>) -> (PathBuf, std::thread::JoinHandle<Vec<String>>) {
        let dir = std::env::temp_dir().join(format!(
            "connlog-docker-{}-{}",
            std::process::id(),
            answers.len()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("docker.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let served = std::thread::spawn(move || {
            let mut asked = Vec::new();
            for answer in answers {
                let (mut stream, _) = listener.accept().unwrap();
                // The whole request, up to its blank line, before answering:
                // closing on unread bytes would reset the agent's read.
                let mut request = Vec::new();
                let mut byte = [0u8; 1];
                while !request.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap() == 1 {
                    request.push(byte[0]);
                }
                let line = String::from_utf8_lossy(&request);
                asked.push(line.lines().next().unwrap_or_default().to_string());
                stream.write_all(answer.as_bytes()).unwrap();
            }
            asked
        });
        (socket, served)
    }

    #[test]
    fn asks_the_engine_with_get_only_and_reads_its_answers() {
        let (socket, served) = engine(vec![
            "HTTP/1.0 200 OK\r\n\r\n[{\"Id\":\"ab12\",\"Names\":[\"/web\"],\"State\":\"running\"},\
             {\"Id\":\"cd34\",\"Names\":[\"/old\"],\"State\":\"exited\"}]",
            "HTTP/1.0 200 OK\r\n\r\n{\"RestartCount\":4}",
            "HTTP/1.0 200 OK\r\n\r\n{\"memory_stats\":{\"usage\":2048,\"stats\":{}}}",
            "HTTP/1.0 200 OK\r\n\r\n{\"RestartCount\":0}",
        ]);
        let source = Containers::new(socket.clone());
        let (listed, readings) = source.read().unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(readings[0].restarts, Some(4));
        assert_eq!(readings[0].usage.and_then(|u| u.memory), Some(2048));
        assert_eq!(readings[1].usage, None);
        assert_eq!(
            served.join().unwrap(),
            [
                "GET /containers/json?all=1 HTTP/1.0",
                "GET /containers/ab12/json HTTP/1.0",
                "GET /containers/ab12/stats?stream=false&one-shot=true HTTP/1.0",
                "GET /containers/cd34/json HTTP/1.0",
            ]
        );
        let _ = std::fs::remove_dir_all(socket.parent().unwrap());
    }

    /// Against this machine's own Docker, where there is one and the user
    /// running the tests may read it: `cargo test -- --ignored docker`.
    #[test]
    #[ignore = "needs a Docker Engine"]
    fn reads_the_docker_on_this_machine() {
        let mut source = Containers::new(PathBuf::from(SOCKET));
        let mut out = Vec::new();
        source.sample(
            Instant::now(),
            Toggles {
                memory: true,
                disk: true,
            },
            &mut out,
        );
        std::thread::sleep(Duration::from_secs(2));
        out.clear();
        source.sample(
            Instant::now(),
            Toggles {
                memory: true,
                disk: true,
            },
            &mut out,
        );
        for series in &out {
            println!("{} {:?} {}", series.name.name, series.label, series.value);
        }
        assert_eq!(values(&out, DOCKER_CONTAINERS).len(), STATES.len());
    }

    #[test]
    fn says_why_the_socket_has_no_answer() {
        assert_eq!(
            get(Path::new("/nonexistent/docker.sock"), "/containers/json"),
            Err(Problem::NoSocket)
        );
        let words = Problem::Refused.words(Path::new(SOCKET));
        assert!(words.contains("usermod -aG docker connlog-agent"));
        assert!(words.contains("root on this host"));
    }
}
