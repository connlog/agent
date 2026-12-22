//! The heaviest processes, grouped by name (what is eating the memory, what
//! is eating the CPU), each readable without privilege from `/proc`:
//!
//! - `proc.group_memory_bytes{process}`: the resident memory of every
//!   process of that name added up, as `top`'s RES column counts it (pages
//!   two processes share count in both, so a group of forked workers can
//!   read more than it holds alone);
//! - `proc.group_cpu_percent{process}`: their CPU time over the minute, as
//!   a share of the host's (every core together, so 100 is the whole
//!   machine), the way a container's is (`docker.container_cpu_percent`).
//!
//! A process's name is its `comm`, the executable's name as the kernel
//! keeps it (at most 15 bytes: `postgres`, `php-fpm8.2`, `node`). Its
//! command line is never read: arguments carry passwords and tokens often
//! enough that the agent leaves them on the host (owner, 2026-12-18).
//! Kernel threads hold no memory of their own and are left out.
//!
//! Which groups: the `BY_MEMORY` largest by memory, then the busiest by CPU
//! not already chosen, then by memory again, `MAX_GROUPS` in all. Each
//! group's memory goes before its CPU, so a host near its budget keeps the
//! memory of the ones it names. CPU is told against the minute before: the
//! first minute after a start sends memory alone. A process that started
//! and ended within the minute is not seen; one that started within it
//! counts all its time.
//!
//! These go last in the upload and only within the host's budget
//! (`WITHIN_BUDGET`): a typical host has room for all ten, the largest for
//! none. A `/proc` mounted with `hidepid` shows the agent its own processes
//! alone; the journal says so once.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::time::Instant;

use super::{
    Series, Source, Toggles, MAX_PROCESS_GROUPS as MAX_GROUPS, PROC_GROUP_CPU, PROC_GROUP_MEMORY,
};
/// How many of them are chosen by memory before CPU has its turn.
const BY_MEMORY: usize = 6;
/// `PF_KTHREAD` in a process's flags: a kernel thread.
const PF_KTHREAD: u64 = 0x0020_0000;

/// What one `/proc/<pid>/stat` says that the groups need.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Stat {
    pub name: String,
    /// User and system time, in clock ticks.
    pub ticks: u64,
    /// When it started, in clock ticks since boot.
    pub start: u64,
    /// Resident pages.
    pub rss_pages: u64,
}

/// One `/proc/<pid>/stat` line read, or none for a kernel thread or a line
/// that does not parse. The name sits in parentheses and may itself hold
/// spaces and parentheses, so the fields are counted from the last `)`.
pub(super) fn parse_stat(line: &str) -> Option<Stat> {
    let open = line.find('(')?;
    let close = line.rfind(')')?;
    let name = line.get(open + 1..close)?.to_string();
    // From the state (field 3) on.
    let fields: Vec<&str> = line.get(close + 1..)?.split_whitespace().collect();
    let field = |n: usize| -> Option<u64> { fields.get(n - 3)?.parse().ok() };
    let flags = field(9)?;
    if flags & PF_KTHREAD != 0 {
        return None;
    }
    Some(Stat {
        name,
        ticks: field(14)?.checked_add(field(15)?)?,
        start: field(22)?,
        rss_pages: field(24)?,
    })
}

/// Every clock tick the host's cores have spent, from `/proc/stat`'s `cpu`
/// line: user to steal (guest time is already inside user).
pub(super) fn host_ticks(proc_stat: &str) -> Option<u64> {
    let line = proc_stat.lines().find(|line| line.starts_with("cpu "))?;
    line.split_whitespace()
        .skip(1)
        .take(8)
        .map(|field| field.parse::<u64>().ok())
        .sum()
}

/// Whether a `/proc/mounts` text mounts `/proc` with processes hidden.
pub(super) fn proc_hidden(mounts: &str) -> bool {
    mounts.lines().any(|line| {
        let mut fields = line.split_whitespace();
        let (_, at, kind, options) = (fields.next(), fields.next(), fields.next(), fields.next());
        at == Some("/proc")
            && kind == Some("proc")
            && options.is_some_and(|options| {
                options.split(',').any(|option| {
                    matches!(
                        option,
                        "hidepid=1"
                            | "hidepid=2"
                            | "hidepid=noaccess"
                            | "hidepid=invisible"
                            | "hidepid=ptraceable"
                    )
                })
            })
    })
}

/// One group's minute: its memory, and its CPU share once there is a
/// minute before.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Group {
    pub name: String,
    pub memory_bytes: f64,
    pub cpu_percent: Option<f64>,
}

/// The groups `MAX_GROUPS` names, in the order they go: by memory, then by
/// CPU, then by memory again; ties by name, so the same ones go each minute.
pub(super) fn chosen(mut groups: Vec<Group>) -> Vec<Group> {
    let cpu = |g: &Group| g.cpu_percent.unwrap_or(0.0);
    groups.sort_by(|a, b| {
        b.memory_bytes
            .total_cmp(&a.memory_bytes)
            .then_with(|| a.name.cmp(&b.name))
    });
    let mut rest = groups.split_off(BY_MEMORY.min(groups.len()));
    let mut picked = groups;
    let mut by_cpu = rest.clone();
    by_cpu.sort_by(|a, b| cpu(b).total_cmp(&cpu(a)).then_with(|| a.name.cmp(&b.name)));
    for group in by_cpu {
        if picked.len() == MAX_GROUPS {
            break;
        }
        if cpu(&group) > 0.0 {
            rest.retain(|other| other.name != group.name);
            picked.push(group);
        }
    }
    // `rest` is still in memory order.
    let room = MAX_GROUPS.saturating_sub(picked.len());
    picked.extend(rest.into_iter().take(room));
    picked
}

/// The minute before, for CPU.
#[derive(Debug, Default)]
struct Before {
    host_ticks: u64,
    /// Clock ticks since boot when it was read.
    uptime_ticks: u64,
    /// Each process's time, by pid and start (a pid used again is another
    /// process).
    ticks: HashMap<(u32, u64), u64>,
}

/// The source: `/proc`, read once a minute.
pub(super) struct ProcessGroups {
    proc: PathBuf,
    page_size: u64,
    clock_ticks: u64,
    before: Option<Before>,
    said_hidden: bool,
}

impl ProcessGroups {
    pub(super) fn new() -> Self {
        // SAFETY: sysconf reads a constant of the running system.
        let (page, tick) = unsafe {
            (
                libc::sysconf(libc::_SC_PAGESIZE),
                libc::sysconf(libc::_SC_CLK_TCK),
            )
        };
        Self {
            proc: PathBuf::from("/proc"),
            page_size: u64::try_from(page).unwrap_or(4096),
            clock_ticks: u64::try_from(tick).unwrap_or(100),
            before: None,
            said_hidden: false,
        }
    }

    /// One minute's groups from every process's stat, the host's ticks and
    /// its uptime in ticks; keeps what the next minute's CPU needs.
    pub(super) fn groups_of(
        &mut self,
        processes: &[(u32, Stat)],
        host_ticks: u64,
        uptime_ticks: u64,
    ) -> Vec<Group> {
        let before = self.before.take();
        let host_delta = before
            .as_ref()
            .and_then(|b| host_ticks.checked_sub(b.host_ticks))
            .filter(|delta| *delta > 0);
        let mut groups: BTreeMap<&str, (u64, u64)> = BTreeMap::new();
        let mut ticks = HashMap::with_capacity(processes.len());
        for (pid, stat) in processes {
            ticks.insert((*pid, stat.start), stat.ticks);
            let used = match &before {
                Some(b) => match b.ticks.get(&(*pid, stat.start)) {
                    Some(was) => stat.ticks.saturating_sub(*was),
                    // Started since the minute before: all its time is
                    // this minute's. One the last scan missed counts none.
                    None if stat.start >= b.uptime_ticks => stat.ticks,
                    None => 0,
                },
                None => 0,
            };
            let entry = groups.entry(stat.name.as_str()).or_default();
            entry.0 += stat.rss_pages.saturating_mul(self.page_size);
            entry.1 += used;
        }
        self.before = Some(Before {
            host_ticks,
            uptime_ticks,
            ticks,
        });
        groups
            .into_iter()
            .filter(|(_, (memory, _))| *memory > 0)
            .map(|(name, (memory, used))| Group {
                name: name.to_string(),
                memory_bytes: memory as f64,
                cpu_percent: host_delta
                    .map(|delta| (used as f64 / delta as f64 * 100.0).clamp(0.0, 100.0)),
            })
            .collect()
    }

    fn read_processes(&self) -> Vec<(u32, Stat)> {
        let Ok(entries) = std::fs::read_dir(&self.proc) else {
            return Vec::new();
        };
        entries
            .flatten()
            .filter_map(|entry| {
                let pid: u32 = entry.file_name().to_str()?.parse().ok()?;
                // Gone since the listing, or not ours to read: passed by.
                let line = std::fs::read_to_string(entry.path().join("stat")).ok()?;
                Some((pid, parse_stat(&line)?))
            })
            .collect()
    }

    fn uptime_ticks(&self) -> Option<u64> {
        let text = std::fs::read_to_string(self.proc.join("uptime")).ok()?;
        let secs: f64 = text.split_whitespace().next()?.parse().ok()?;
        Some((secs * self.clock_ticks as f64) as u64)
    }

    fn say_if_hidden(&mut self) {
        if self.said_hidden {
            return;
        }
        self.said_hidden = true;
        if std::fs::read_to_string(Path::new("/proc/mounts"))
            .is_ok_and(|mounts| proc_hidden(&mounts))
        {
            log::info!(
                "Top processes: /proc is mounted with hidepid, so only the agent's own \
                 processes are seen"
            );
        }
    }
}

impl Source for ProcessGroups {
    fn label(&self) -> &'static str {
        "/proc/<pid>/stat"
    }

    fn sample(&mut self, _now: Instant, _toggles: Toggles, out: &mut Vec<Series>) {
        self.say_if_hidden();
        let Some(host) = std::fs::read_to_string(self.proc.join("stat"))
            .ok()
            .as_deref()
            .and_then(host_ticks)
        else {
            return;
        };
        let Some(uptime) = self.uptime_ticks() else {
            return;
        };
        let processes = self.read_processes();
        for group in chosen(self.groups_of(&processes, host, uptime)) {
            let label = Some(group.name);
            out.push(Series::new(
                PROC_GROUP_MEMORY,
                label.clone(),
                group.memory_bytes,
            ));
            if let Some(cpu) = group.cpu_percent {
                out.push(Series::new(PROC_GROUP_CPU, label, cpu));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stat line with the fields the groups read set and the rest 0.
    fn stat_line(
        pid: u32,
        name: &str,
        flags: u64,
        utime: u64,
        stime: u64,
        start: u64,
        rss: u64,
    ) -> String {
        // Fields 3 to 24: state, then 4..=24.
        let mut fields = vec!["S".to_string()];
        for n in 4..=24 {
            let value = match n {
                9 => flags,
                14 => utime,
                15 => stime,
                22 => start,
                24 => rss,
                _ => 0,
            };
            fields.push(value.to_string());
        }
        format!("{pid} ({name}) {} 0 0 0", fields.join(" "))
    }

    fn stat(name: &str, ticks: u64, start: u64, rss_pages: u64) -> Stat {
        Stat {
            name: name.into(),
            ticks,
            start,
            rss_pages,
        }
    }

    #[test]
    fn reads_a_stat_line_whatever_the_name_holds() {
        let line = stat_line(42, "my (odd) name", 0x40_0100, 70, 30, 5000, 256);
        assert_eq!(
            parse_stat(&line),
            Some(stat("my (odd) name", 100, 5000, 256))
        );
    }

    #[test]
    fn leaves_out_kernel_threads_and_broken_lines() {
        assert_eq!(
            parse_stat(&stat_line(2, "kthreadd", PF_KTHREAD, 1, 1, 1, 0)),
            None
        );
        assert_eq!(parse_stat("42 (cut short) S 1 2"), None);
        assert_eq!(parse_stat("garbage"), None);
    }

    #[test]
    fn adds_up_the_host_cores_from_user_to_steal() {
        let text = "cpu  10 1 20 300 5 0 2 3 7 0\ncpu0 5 0 10 150 2 0 1 1 3 0\n";
        assert_eq!(host_ticks(text), Some(341));
        assert_eq!(host_ticks("intr 1 2 3\n"), None);
    }

    #[test]
    fn knows_a_proc_with_hidden_processes() {
        assert!(proc_hidden(
            "proc /proc proc rw,nosuid,hidepid=invisible 0 0\n"
        ));
        assert!(proc_hidden("proc /proc proc rw,hidepid=2,gid=10 0 0\n"));
        assert!(!proc_hidden("proc /proc proc rw,nosuid,nodev,noexec 0 0\n"));
        assert!(!proc_hidden("proc /proc proc rw,hidepid=0 0 0\n"));
    }

    #[test]
    fn groups_by_name_and_tells_cpu_against_the_minute_before() {
        let mut source = ProcessGroups {
            proc: PathBuf::from("/nonexistent"),
            page_size: 4096,
            clock_ticks: 100,
            before: None,
            said_hidden: false,
        };
        let first = vec![
            (10, stat("php-fpm", 100, 1_000, 1_000)),
            (11, stat("php-fpm", 50, 1_000, 500)),
            (20, stat("postgres", 400, 900, 3_000)),
        ];
        // The first minute: memory alone.
        let groups = source.groups_of(&first, 10_000, 50_000);
        assert_eq!(
            groups,
            vec![
                Group {
                    name: "php-fpm".into(),
                    memory_bytes: 1_500.0 * 4096.0,
                    cpu_percent: None,
                },
                Group {
                    name: "postgres".into(),
                    memory_bytes: 3_000.0 * 4096.0,
                    cpu_percent: None,
                },
            ]
        );

        // A minute on, the host spent 1,000 ticks: php-fpm 10 + 30, postgres
        // 100, a new worker since (started after the last read) 20, and one
        // that the last scan missed, started long ago, none.
        let second = vec![
            (10, stat("php-fpm", 110, 1_000, 1_000)),
            (11, stat("php-fpm", 80, 1_000, 500)),
            (12, stat("php-fpm", 20, 50_500, 100)),
            (20, stat("postgres", 500, 900, 3_000)),
            (30, stat("sshd", 900, 10, 10)),
        ];
        let groups = source.groups_of(&second, 11_000, 56_000);
        let cpu: BTreeMap<_, _> = groups
            .iter()
            .map(|g| (g.name.as_str(), g.cpu_percent))
            .collect();
        assert_eq!(cpu["php-fpm"], Some(6.0));
        assert_eq!(cpu["postgres"], Some(10.0));
        assert_eq!(cpu["sshd"], Some(0.0));

        // A pid used again by another process is a new one, not a delta.
        let third = vec![(10, stat("cron", 5, 56_100, 10))];
        let groups = source.groups_of(&third, 12_000, 62_000);
        assert_eq!(groups[0].cpu_percent, Some(0.5));
    }

    #[test]
    fn chooses_six_by_memory_then_the_busiest_then_memory_again() {
        let group = |name: &str, memory: f64, cpu: f64| Group {
            name: name.into(),
            memory_bytes: memory,
            cpu_percent: Some(cpu),
        };
        let mut groups: Vec<Group> = (0..14)
            .map(|i| group(&format!("m{i:02}"), 1000.0 - i as f64, 0.0))
            .collect();
        groups.push(group("busy-a", 1.0, 40.0));
        groups.push(group("busy-b", 2.0, 20.0));
        let names: Vec<String> = chosen(groups).into_iter().map(|g| g.name).collect();
        assert_eq!(
            names,
            ["m00", "m01", "m02", "m03", "m04", "m05", "busy-a", "busy-b", "m06", "m07"]
        );
        // Fewer than ten: all of them.
        assert_eq!(chosen(vec![group("one", 1.0, 0.0)]).len(), 1);
        assert!(chosen(Vec::new()).is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn this_host_answers_without_privilege() {
        let mut source = ProcessGroups::new();
        let toggles = Toggles {
            memory: true,
            disk: true,
        };
        let mut out = Vec::new();
        source.sample(Instant::now(), toggles, &mut out);
        // The test runner itself holds memory.
        assert!(out
            .iter()
            .any(|s| s.name == PROC_GROUP_MEMORY && s.value > 0.0));
        assert!(out.iter().all(|s| s.name != PROC_GROUP_CPU));
        assert!(out.len() <= MAX_GROUPS);
        // CPU shares need the host's clock to have ticked in between (10 ms),
        // which an optimised build can beat.
        let ticks = || host_ticks(&std::fs::read_to_string("/proc/stat").unwrap());
        let before = ticks();
        while ticks() == before {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let mut out = Vec::new();
        source.sample(Instant::now(), toggles, &mut out);
        assert!(out.iter().any(|s| s.name == PROC_GROUP_CPU));
    }
}
