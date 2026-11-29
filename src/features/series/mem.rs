//! Available memory and swap (M.5), from `/proc/meminfo`, readable without
//! privilege: what the kernel says could be had without swapping
//! (`MemAvailable`, left out on a kernel too old to say), and swap in use
//! and in all.

use std::time::Instant;

use super::{Series, Source, Toggles, MEM_AVAILABLE, MEM_SWAP_TOTAL, MEM_SWAP_USED};

/// A `/proc/meminfo` field in bytes (the file counts kB).
fn field(text: &str, key: &str) -> Option<u64> {
    text.lines().find_map(|line| {
        let rest = line.strip_prefix(key)?.strip_prefix(':')?;
        let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
        Some(kb.saturating_mul(1024))
    })
}

/// The series for one reading of `/proc/meminfo`.
pub(super) fn sample_text(text: &str, out: &mut Vec<Series>) {
    if let Some(available) = field(text, "MemAvailable") {
        out.push(Series::new(MEM_AVAILABLE, None, available as f64));
    }
    if let (Some(total), Some(free)) = (field(text, "SwapTotal"), field(text, "SwapFree")) {
        out.push(Series::new(
            MEM_SWAP_USED,
            None,
            total.saturating_sub(free) as f64,
        ));
        out.push(Series::new(MEM_SWAP_TOTAL, None, total as f64));
    }
}

/// The memory source.
pub(super) struct Memory;

impl Source for Memory {
    fn label(&self) -> &'static str {
        "/proc/meminfo"
    }

    fn sample(&mut self, _now: Instant, toggles: Toggles, out: &mut Vec<Series>) {
        if !toggles.memory {
            return;
        }
        if let Ok(text) = std::fs::read_to_string("/proc/meminfo") {
            sample_text(&text, out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MEMINFO: &str = "MemTotal:       16303180 kB\nMemFree:         1048576 kB\nMemAvailable:    6291456 kB\nBuffers:          102400 kB\nSwapCached:            0 kB\nSwapTotal:       2097152 kB\nSwapFree:        1572864 kB\n";

    #[test]
    fn reads_available_memory_and_swap_in_bytes() {
        let mut out = Vec::new();
        sample_text(MEMINFO, &mut out);
        assert_eq!(
            out,
            vec![
                Series::new(MEM_AVAILABLE, None, 6_442_450_944.0),
                Series::new(MEM_SWAP_USED, None, 536_870_912.0),
                Series::new(MEM_SWAP_TOTAL, None, 2_147_483_648.0),
            ]
        );
    }

    #[test]
    fn a_kernel_without_mem_available_sends_swap_only() {
        let old = MEMINFO.replace("MemAvailable:    6291456 kB\n", "");
        let mut out = Vec::new();
        sample_text(&old, &mut out);
        assert_eq!(
            out.iter().map(|s| s.name.name).collect::<Vec<_>>(),
            ["mem.swap_used_bytes", "mem.swap_total_bytes"]
        );
        // A key is matched whole: SwapCached is not SwapTotal.
        assert_eq!(field(MEMINFO, "Swap"), None);
    }

    #[test]
    fn no_swap_is_zero_of_zero() {
        let mut out = Vec::new();
        sample_text("SwapTotal: 0 kB\nSwapFree: 0 kB\n", &mut out);
        assert_eq!(
            out,
            vec![
                Series::new(MEM_SWAP_USED, None, 0.0),
                Series::new(MEM_SWAP_TOTAL, None, 0.0),
            ]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reads_this_host_and_nothing_with_memory_off() {
        let on = Toggles {
            memory: true,
            disk: true,
        };
        let mut out = Vec::new();
        Memory.sample(Instant::now(), on, &mut out);
        assert!(out.iter().any(|s| s.name == MEM_AVAILABLE && s.value > 0.0));

        let mut out = Vec::new();
        let off = Toggles {
            memory: false,
            ..on
        };
        Memory.sample(Instant::now(), off, &mut out);
        assert!(out.is_empty());
    }
}
