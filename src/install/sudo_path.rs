//! `sudo connlog-agent` where sudo does not look in `/usr/local/bin`.
//!
//! RHEL and its rebuilds ship a `secure_path` without it, so every command
//! the installer, the console and the docs print answered "command not
//! found" there. On such a host the install, and the refresh every update
//! runs, put a link in `/usr/bin`. Any other host gets nothing.

use std::fs;
use std::path::Path;

use crate::platform::INSTALLED_BINARY;

const LINK: &str = "/usr/bin/connlog-agent";
const SUDOERS: &str = "/etc/sudoers";
const SUDOERS_DIR: &str = "/etc/sudoers.d";

/// The `secure_path` a sudoers file sets for everyone, the last one winning.
fn secure_path(sudoers: &str) -> Option<&str> {
    sudoers.lines().rev().find_map(|line| {
        let (scope, settings) = line.trim().split_once(char::is_whitespace)?;
        if scope != "Defaults" {
            return None;
        }
        let value = settings
            .trim_start()
            .strip_prefix("secure_path")?
            .trim_start()
            .strip_prefix('=')?
            .trim_start();
        match value.strip_prefix('"') {
            Some(quoted) => quoted.split('"').next(),
            None => value.split([',', ' ', '\t']).next(),
        }
    })
}

/// Whether sudo is told where to look, and not told of the agent's directory.
fn sudo_misses_the_agent(sudoers: &str) -> bool {
    let dir = Path::new(INSTALLED_BINARY).parent();
    secure_path(sudoers).is_some_and(|path| !path.split(':').any(|d| Some(Path::new(d)) == dir))
}

/// `/etc/sudoers` and what it includes, in the order sudo reads them.
fn read_sudoers() -> String {
    let mut files: Vec<_> = fs::read_dir(SUDOERS_DIR)
        .map(|dir| dir.filter_map(|e| e.ok().map(|e| e.path())).collect())
        .unwrap_or_default();
    // sudo skips these names in an included directory.
    files.retain(|path| {
        path.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| !n.contains('.') && !n.ends_with('~'))
    });
    files.sort();
    files.insert(0, SUDOERS.into());
    files
        .iter()
        .filter_map(|path| fs::read_to_string(path).ok())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Put the link where sudo needs it. Never a reason to stop: the full path
/// works without it.
pub fn link() {
    if !sudo_misses_the_agent(&read_sudoers()) {
        return;
    }
    // Something already there, the link or a file that is not ours, stays.
    if fs::symlink_metadata(LINK).is_ok() {
        return;
    }
    match std::os::unix::fs::symlink(INSTALLED_BINARY, LINK) {
        Ok(()) => println!("  Linked {LINK}, because sudo does not look in /usr/local/bin here"),
        Err(e) => println!("  Could not link {LINK} ({e}): use sudo {INSTALLED_BINARY}"),
    }
}

/// Remove the link, and only a link to the agent.
pub fn unlink() {
    if fs::read_link(LINK).is_ok_and(|target| target == Path::new(INSTALLED_BINARY)) {
        let _ = fs::remove_file(LINK);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rocky_s_sudo_misses_the_agent() {
        // Rocky 9's /etc/sudoers.
        assert!(sudo_misses_the_agent(
            "Defaults    env_keep += \"LANG\"\n# Defaults   secure_path = /usr/local/bin\nDefaults    secure_path = /sbin:/bin:/usr/sbin:/usr/bin\nroot\tALL=(ALL) \tALL\n"
        ));
        // Fedora and Debian name it; quoted or not.
        assert!(!sudo_misses_the_agent(
            "Defaults    secure_path = /usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/var/lib/snapd/snap/bin\n"
        ));
        assert!(!sudo_misses_the_agent(
            "Defaults\tsecure_path=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\"\n"
        ));
        // Without one, sudo keeps the caller's PATH.
        assert!(!sudo_misses_the_agent("Defaults\tenv_reset\n"));
        assert!(!sudo_misses_the_agent(""));
    }

    #[test]
    fn a_later_secure_path_wins_and_one_user_s_does_not_count() {
        assert!(!sudo_misses_the_agent(
            "Defaults secure_path = /usr/bin\nDefaults secure_path = /usr/bin:/usr/local/bin\n"
        ));
        assert!(!sudo_misses_the_agent(
            "Defaults:backup secure_path = /usr/bin\n"
        ));
    }
}
