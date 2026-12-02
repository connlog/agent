//! Temperatures (M.6), from the kernel's hardware monitoring tree
//! (`/sys/class/hwmon/*/temp*_input`, millidegrees), readable without
//! privilege. A machine can have dozens of sensors and most say the same
//! thing, so an upload carries the few that tell one part from another: each
//! processor package, each NVMe drive, the board, and only then single cores.
//! The choice is by what a sensor is, never by how hot it reads, so the same
//! sensors go out every minute and each draws one unbroken line.

use std::path::Path;
use std::time::Instant;

use super::{Series, Source, Toggles, MAX_LABEL_VALUE_BYTES, TEMP_CELSIUS};

/// How many sensors an upload carries.
pub const MAX_SENSORS: usize = 6;

/// What a working sensor can read, in degrees: outside it the chip is absent
/// or reporting a placeholder.
const PLAUSIBLE: std::ops::RangeInclusive<f64> = -40.0..=150.0;

#[derive(Debug, Clone, PartialEq)]
pub(super) struct Reading {
    /// The chip's name (`coretemp`, `nvme`, `k10temp`).
    pub chip: String,
    /// Its place in the tree (`hwmon3` is 3): tells two chips of a name apart.
    pub hwmon: u32,
    /// The input's number (`temp2_input` is 2).
    pub input: u32,
    /// The chip's own word for the input, when it has one (`Package id 0`).
    pub label: Option<String>,
    pub celsius: f64,
}

/// Which sensors go first: a lower number is kept before a higher one.
fn rank(reading: &Reading) -> u8 {
    let label = reading.label.as_deref().unwrap_or("");
    match reading.chip.as_str() {
        "coretemp" if label.starts_with("Package") => 0,
        "k10temp" | "zenpower" if matches!(label, "Tctl" | "Tdie") => 0,
        "cpu_thermal" | "soc_thermal" => 0,
        "nvme" if label == "Composite" || label.is_empty() => 1,
        "coretemp" => 4,
        "nvme" => 3,
        _ => 2,
    }
}

fn number(name: &str, prefix: &str, suffix: &str) -> Option<u32> {
    name.strip_prefix(prefix)?
        .strip_suffix(suffix)?
        .parse()
        .ok()
}

fn trimmed(path: &Path) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_string())
}

/// Every plausible reading under a hwmon tree.
pub(super) fn read_tree(root: &Path) -> Vec<Reading> {
    let mut readings = Vec::new();
    let Ok(chips) = std::fs::read_dir(root) else {
        return readings;
    };
    for chip_dir in chips.flatten() {
        let Some(hwmon) = number(&chip_dir.file_name().to_string_lossy(), "hwmon", "") else {
            continue;
        };
        let dir = chip_dir.path();
        let Some(chip) = trimmed(&dir.join("name")) else {
            continue;
        };
        let Ok(files) = std::fs::read_dir(&dir) else {
            continue;
        };
        for file in files.flatten() {
            let Some(input) = number(&file.file_name().to_string_lossy(), "temp", "_input") else {
                continue;
            };
            let Some(milli) = trimmed(&file.path()).and_then(|t| t.parse::<f64>().ok()) else {
                continue;
            };
            let celsius = milli / 1000.0;
            if !PLAUSIBLE.contains(&celsius) {
                continue;
            }
            readings.push(Reading {
                chip: chip.clone(),
                hwmon,
                input,
                label: trimmed(&dir.join(format!("temp{input}_label"))),
                celsius,
            });
        }
    }
    readings
}

/// A sensor's name on the wire: the chip and its word for the input, cut to
/// what a label may hold, with nothing a terminal would act on.
fn sensor_name(reading: &Reading) -> String {
    let word = match &reading.label {
        Some(label) => label.clone(),
        None => format!("temp{}", reading.input),
    };
    let mut name: String = format!("{} {}", reading.chip, word)
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    while name.len() > MAX_LABEL_VALUE_BYTES - 4 {
        name.pop();
    }
    name
}

/// The series for one reading of the tree: the first `MAX_SENSORS` by what
/// they are, a second chip of a name numbered (`nvme Composite #2`).
pub(super) fn series_of(mut readings: Vec<Reading>, out: &mut Vec<Series>) {
    readings.sort_by(|a, b| {
        (rank(a), &a.chip, a.hwmon, a.input).cmp(&(rank(b), &b.chip, b.hwmon, b.input))
    });
    let mut used: Vec<String> = Vec::new();
    for reading in readings.iter().take(MAX_SENSORS) {
        let base = sensor_name(reading);
        let same = used.iter().filter(|name| **name == base).count();
        used.push(base.clone());
        let name = if same == 0 {
            base
        } else {
            format!("{base} #{}", same + 1)
        };
        out.push(Series::new(TEMP_CELSIUS, Some(name), reading.celsius));
    }
}

/// The temperature source.
pub(super) struct Temperatures;

impl Source for Temperatures {
    fn label(&self) -> &'static str {
        "/sys/class/hwmon"
    }

    fn sample(&mut self, _now: Instant, _toggles: Toggles, out: &mut Vec<Series>) {
        series_of(read_tree(Path::new("/sys/class/hwmon")), out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reading(chip: &str, hwmon: u32, input: u32, label: Option<&str>, celsius: f64) -> Reading {
        Reading {
            chip: chip.to_string(),
            hwmon,
            input,
            label: label.map(str::to_string),
            celsius,
        }
    }

    fn names(readings: Vec<Reading>) -> Vec<(String, f64)> {
        let mut out = Vec::new();
        series_of(readings, &mut out);
        out.into_iter()
            .map(|s| (s.label.unwrap_or_default(), s.value))
            .collect()
    }

    #[test]
    fn reads_a_tree_in_degrees_and_skips_what_no_sensor_reads() {
        let root = std::env::temp_dir().join(format!("connlog-hwmon-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let chip = root.join("hwmon2");
        std::fs::create_dir_all(&chip).unwrap();
        std::fs::write(chip.join("name"), "coretemp\n").unwrap();
        std::fs::write(chip.join("temp1_input"), "54000\n").unwrap();
        std::fs::write(chip.join("temp1_label"), "Package id 0\n").unwrap();
        std::fs::write(chip.join("temp2_input"), "-273150\n").unwrap();
        std::fs::write(chip.join("temp3_input"), "not a number\n").unwrap();
        std::fs::write(chip.join("temp1_max"), "100000\n").unwrap();
        // Not a chip: no name.
        std::fs::create_dir(root.join("hwmon9")).unwrap();

        let read = read_tree(&root);
        let missing = read_tree(&root.join("missing"));
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(
            read,
            vec![reading("coretemp", 2, 1, Some("Package id 0"), 54.0)]
        );
        assert!(missing.is_empty());
    }

    #[test]
    fn packages_and_drives_go_before_single_cores() {
        let mut readings = vec![reading("coretemp", 1, 1, Some("Package id 0"), 60.0)];
        for core in 0..8 {
            readings.push(reading(
                "coretemp",
                1,
                core + 2,
                Some(&format!("Core {core}")),
                90.0,
            ));
        }
        readings.push(reading("nvme", 3, 1, Some("Composite"), 38.0));
        readings.push(reading("nvme", 4, 1, Some("Composite"), 41.0));
        readings.push(reading("acpitz", 0, 1, None, 27.8));

        let sent = names(readings);
        assert_eq!(sent.len(), MAX_SENSORS);
        assert_eq!(
            sent[..4],
            [
                ("coretemp Package id 0".to_string(), 60.0),
                ("nvme Composite".to_string(), 38.0),
                ("nvme Composite #2".to_string(), 41.0),
                ("acpitz temp1".to_string(), 27.8),
            ]
        );
        // The hottest cores do not push a cooler package or drive out.
        assert_eq!(sent[4].0, "coretemp Core 0");
    }

    #[test]
    fn a_name_fits_a_label_and_holds_no_control_character() {
        let long = "x".repeat(200);
        let sent = names(vec![
            reading("chip", 0, 1, Some(&long), 30.0),
            reading("chip", 1, 1, Some(&long), 31.0),
            reading("odd\u{7}", 2, 1, Some("a\tb"), 32.0),
        ]);
        for (name, _) in &sent {
            assert!(name.len() <= MAX_LABEL_VALUE_BYTES, "{name}");
            assert!(!name.chars().any(char::is_control), "{name:?}");
        }
        assert!(sent[1].0.ends_with(" #2"));
    }
}
