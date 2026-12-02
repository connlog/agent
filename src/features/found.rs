//! What this host runs that ConnLog could read with an integration, said on
//! every heartbeat (`X-Found`) so the console can offer the steps to set it
//! up. Today one thing: Proxmox VE.
//!
//! Looked for by the presence of two fixed paths, as the unprivileged service
//! account: nothing is opened, read or run, and no name, path or version
//! leaves the host, only `on` or `off`. Finding it sets nothing up: reading
//! Proxmox takes an API token that root adds with
//! `connlog-agent integration add`.

use std::path::Path;

pub const FOUND_HEADER: &str = "X-Found";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Found {
    /// This host is a Proxmox VE node.
    pub proxmox: bool,
}

impl Found {
    /// What is on this host, looked for once at startup.
    pub fn detect() -> Self {
        Self::detect_in(Path::new("/"))
    }

    fn detect_in(root: &Path) -> Self {
        Self {
            // The cluster filesystem's mount point, or the API's own shell:
            // either is on every node, and neither on a Proxmox guest.
            proxmox: root.join("etc/pve").is_dir() || root.join("usr/bin/pvesh").is_file(),
        }
    }

    /// `proxmox=on`: keys in a fixed order, as `X-Host-Settings` has them.
    pub fn header_value(&self) -> String {
        format!("proxmox={}", if self.proxmox { "on" } else { "off" })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("connlog-found-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn finds_a_proxmox_node_by_either_path_and_nothing_on_a_bare_host() {
        let dir = temp_dir("node");
        assert!(!Found::detect_in(&dir).proxmox);

        std::fs::create_dir_all(dir.join("etc/pve")).unwrap();
        assert!(Found::detect_in(&dir).proxmox);

        let other = temp_dir("shell");
        std::fs::create_dir_all(other.join("usr/bin")).unwrap();
        std::fs::write(other.join("usr/bin/pvesh"), "").unwrap();
        assert!(Found::detect_in(&other).proxmox);

        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(other);
    }

    #[test]
    fn says_it_as_one_pair() {
        assert_eq!(Found { proxmox: true }.header_value(), "proxmox=on");
        assert_eq!(Found { proxmox: false }.header_value(), "proxmox=off");
    }
}
