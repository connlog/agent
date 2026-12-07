//! Processes, open files and TCP connections (roadmap M.6), each readable
//! without privilege:
//!
//! - `proc.count`: the processes running, one numbered directory each in
//!   `/proc` (threads are not counted);
//! - `fd.allocated`: the file handles the kernel has handed out, from
//!   `/proc/sys/fs/file-nr` (allocated less unused, which has read 0 since
//!   Linux 2.6). Its third figure, the ceiling, is left out: on most hosts
//!   it is so large that a share of it reads 0;
//! - `tcp.connections`: this host's TCP sockets by state, IPv4 and IPv6
//!   together, from `/proc/net/tcp{,6}`'s state column: `established`,
//!   `time_wait` and `close_wait`, the last the one that grows when a
//!   program forgets to close what its peer closed. All three go every
//!   minute, 0 included, so the lines do not break.
//!
//! These go last in the upload and only within the host's budget
//! (`HOST_BUDGET_SERIES`): a host that sends every interface, mount, device,
//! sensor and pool there is room for leaves them out.

use std::io::{BufRead, BufReader};
use std::path::Path;
use std::time::Instant;

use super::{Series, Source, Toggles, FD_ALLOCATED, PROC_COUNT, TCP_CONNECTIONS};

/// The states sent, as `/proc/net/tcp` writes them, and their labels.
pub(super) const TCP_STATES: [(&str, &str); 3] = [
    ("01", "established"),
    ("06", "time_wait"),
    ("08", "close_wait"),
];

/// How many processes `dir` (`/proc`) holds: its all-digit entries.
pub(super) fn process_count(dir: &Path) -> Option<usize> {
    let entries = std::fs::read_dir(dir).ok()?;
    Some(
        entries
            .flatten()
            .filter(|entry| {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                !name.is_empty() && name.bytes().all(|b| b.is_ascii_digit())
            })
            .count(),
    )
}

/// The handles in use from `file-nr`'s text: allocated less unused.
pub(super) fn allocated_files(text: &str) -> Option<u64> {
    let mut fields = text.split_whitespace();
    let allocated: u64 = fields.next()?.parse().ok()?;
    let unused: u64 = fields.next()?.parse().ok()?;
    Some(allocated.saturating_sub(unused))
}

/// Adds one `/proc/net/tcp` or `tcp6` file's sockets to `counts`, by
/// `TCP_STATES`' order. Read line by line: a busy host has a long file.
pub(super) fn count_states(reader: impl BufRead, counts: &mut [u64; 3]) {
    for line in reader.lines().skip(1).map_while(Result::ok) {
        // sl, local address, remote address, st, …
        let Some(state) = line.split_whitespace().nth(3) else {
            continue;
        };
        if let Some(i) = TCP_STATES
            .iter()
            .position(|(code, _)| state.eq_ignore_ascii_case(code))
        {
            counts[i] += 1;
        }
    }
}

/// The process count and the file handles in use.
pub(super) struct Processes;

impl Source for Processes {
    fn label(&self) -> &'static str {
        "/proc and /proc/sys/fs/file-nr"
    }

    fn sample(&mut self, _now: Instant, _toggles: Toggles, out: &mut Vec<Series>) {
        if let Some(count) = process_count(Path::new("/proc")) {
            out.push(Series::new(PROC_COUNT, None, count as f64));
        }
        if let Some(files) = std::fs::read_to_string("/proc/sys/fs/file-nr")
            .ok()
            .as_deref()
            .and_then(allocated_files)
        {
            out.push(Series::new(FD_ALLOCATED, None, files as f64));
        }
    }
}

/// The TCP sockets by state.
pub(super) struct TcpStates;

impl Source for TcpStates {
    fn label(&self) -> &'static str {
        "/proc/net/tcp"
    }

    fn sample(&mut self, _now: Instant, _toggles: Toggles, out: &mut Vec<Series>) {
        let mut counts = [0u64; 3];
        let mut read = false;
        // A host without IPv6 has no tcp6; one with neither sends nothing.
        for file in ["/proc/net/tcp", "/proc/net/tcp6"] {
            if let Ok(f) = std::fs::File::open(file) {
                count_states(BufReader::new(f), &mut counts);
                read = true;
            }
        }
        if !read {
            return;
        }
        for ((_, state), count) in TCP_STATES.iter().zip(counts) {
            out.push(Series::new(
                TCP_CONNECTIONS,
                Some((*state).to_string()),
                count as f64,
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0000000000000000 100 0 0 10 0
   1: 0100007F:1F90 0100007F:D4C2 01 00000000:00000000 00:00000000 00000000  1000        0 2 1 0000000000000000 20 4 30 10 -1
   2: 0100007F:D4C2 0100007F:1F90 01 00000000:00000000 00:00000000 00000000  1000        0 3 1 0000000000000000 20 4 30 10 -1
   3: 0A000002:0016 0A000063:C350 06 00000000:00000000 03:00000F9B 00000000     0        0 0 3 0000000000000000
   4: 0A000002:1F90 0A000063:C351 08 00000000:00000000 00:00000000 00000000  1000        0 4 1 0000000000000000 20 4 30 10 -1
";

    #[test]
    fn counts_the_three_states_and_passes_by_the_rest() {
        let mut counts = [0; 3];
        count_states(TCP.as_bytes(), &mut counts);
        // The listener (0A) is not counted.
        assert_eq!(counts, [2, 1, 1]);
        // tcp6 adds to the same counts.
        count_states(TCP.as_bytes(), &mut counts);
        assert_eq!(counts, [4, 2, 2]);
        // A header alone, or a line cut short, counts nothing.
        let mut none = [0; 3];
        count_states(
            "  sl  local_address\n   0: 00000000:0016\n".as_bytes(),
            &mut none,
        );
        assert_eq!(none, [0, 0, 0]);
    }

    #[test]
    fn reads_the_handles_in_use() {
        assert_eq!(
            allocated_files("4128\t0\t9223372036854775807\n"),
            Some(4128)
        );
        assert_eq!(allocated_files("4128 100 1000"), Some(4028));
        assert_eq!(allocated_files("garbage"), None);
        assert_eq!(allocated_files(""), None);
    }

    #[test]
    fn counts_the_numbered_directories_alone() {
        let dir = std::env::temp_dir().join(format!("connlog-procs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for name in ["1", "42", "4096", "self", "sys", "1a"] {
            std::fs::create_dir_all(dir.join(name)).unwrap();
        }
        std::fs::write(dir.join("7"), "a file named like a process").unwrap();
        // Every numbered entry, as /proc's are directories.
        assert_eq!(process_count(&dir), Some(4));
        assert_eq!(process_count(&dir.join("missing")), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn this_host_answers_without_privilege() {
        let mut out = Vec::new();
        Processes.sample(
            Instant::now(),
            Toggles {
                memory: true,
                disk: true,
            },
            &mut out,
        );
        assert!(out.iter().any(|s| s.name == PROC_COUNT && s.value >= 1.0));
        let mut out = Vec::new();
        TcpStates.sample(
            Instant::now(),
            Toggles {
                memory: true,
                disk: true,
            },
            &mut out,
        );
        assert!(out.is_empty() || out.len() == 3);
    }
}
