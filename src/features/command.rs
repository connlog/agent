//! A command a source asks once a minute (or less): run with a cleared
//! environment and the platform's safe `PATH`, no stdin, a deadline and a
//! cap on what is read of its answer. The answer is read while the command
//! runs, so one that writes more than a pipe holds finishes instead of
//! blocking until the deadline.

use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// `program args`'s standard output, at most `max_bytes` of it; none when
/// the program is absent, slower than `timeout` or exits other than 0.
pub(crate) fn output_within(
    program: &str,
    args: &[&str],
    timeout: Duration,
    max_bytes: u64,
) -> Option<String> {
    let (success, out) = answer_within(program, args, timeout, max_bytes)?;
    success.then_some(out)
}

/// The same, whatever the exit status, with whether it was 0: for a command
/// such as `smartctl` whose status is a bit mask of what it found, so a
/// failing disk exits other than 0 with the very answer that says so.
pub(crate) fn answer_within(
    program: &str,
    args: &[&str],
    timeout: Duration,
    max_bytes: u64,
) -> Option<(bool, String)> {
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .env("PATH", crate::platform::SAFE_PATH)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdout = child.stdout.take()?;
    // Read to the end even past the cap, so the command never blocks on a
    // full pipe; only the first `max_bytes` are kept.
    let reader = std::thread::spawn(move || {
        let mut kept = Vec::new();
        let mut stdout = stdout;
        let _ = (&mut stdout).take(max_bytes).read_to_end(&mut kept);
        let _ = std::io::copy(&mut stdout, &mut std::io::sink());
        kept
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(25)),
            _ => {
                // Not joined: a grandchild the command left running may hold
                // the pipe open, and the reader ends when it does.
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    let out = reader.join().ok()?;
    Some((status.success(), String::from_utf8_lossy(&out).into_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_long_answer_without_blocking_and_keeps_the_cap() {
        // 200 KB, more than a pipe holds.
        let out = output_within(
            "sh",
            &["-c", "head -c 200000 /dev/zero | tr '\\0' x"],
            Duration::from_secs(5),
            1000,
        )
        .unwrap();
        assert_eq!(out.len(), 1000);
    }

    #[test]
    fn refuses_a_slow_failing_or_absent_command() {
        assert!(output_within("sh", &["-c", "sleep 5"], Duration::from_millis(100), 10).is_none());
        assert!(output_within("sh", &["-c", "exit 3"], Duration::from_secs(1), 10).is_none());
        assert!(output_within("no-such-command-x", &[], Duration::from_secs(1), 10).is_none());
    }

    #[test]
    fn answer_within_keeps_what_a_failing_command_said() {
        let (success, out) = answer_within(
            "sh",
            &["-c", "echo found; exit 4"],
            Duration::from_secs(1),
            100,
        )
        .unwrap();
        assert!(!success);
        assert_eq!(out, "found\n");
    }
}
