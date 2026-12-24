//! Root's half of the security report (E.2):
//! `connlog-agent collect-security`, run by `connlog-agent-security.timer`
//! every 15 minutes, as SMART's collector is (`install/linux.rs`).
//!
//! What it reads, and the only things it leaves for the agent:
//!
//! * **Hardening checks**: the SSH daemon's effective settings (`sshd -T`),
//!   whether a firewall filters what comes in (`nft`, else `iptables-save`),
//!   whether security updates install by themselves, whether the clock is
//!   synchronised. Each a pass, a fail, or nothing when it does not apply.
//! * **Persistence items**: login users and uid 0, members of sudo, wheel
//!   and admin, sudoers files, every user's `authorized_keys` (the key's
//!   SHA-256 fingerprint, as `ssh-keygen -l` prints it, and a hash of its
//!   options; never the key or its comment), sshd's configuration, cron,
//!   systemd units under `/etc` and `/usr/local`, `/etc/ld.so.preload` and
//!   set-uid or set-gid programs in the system's program directories and
//!   the world-writable ones. Each as a kind, an id (a path, a user name, a
//!   fingerprint) and a hash of what it holds: the platform tells what was
//!   added, removed or changed, never what a file says.
//! * **Logins over SSH** since the last run, from the journal: how many
//!   failed and from how many sources, and each accepted login's user,
//!   method and source. A source is a keyed hash whose key never leaves this
//!   host (`/var/lib/connlog-security/salt`, root's alone), unless agent.conf
//!   says `CONNLOG_SHARE_LOGIN_SOURCES=true`.
//! * **Defenders**: whether fail2ban and CrowdSec run, how many addresses
//!   they hold banned, and whether fail2ban's bans reach a firewall.
//!
//! It runs as root over a directory the service account owns, so it writes
//! there as SMART does (`write_owned_like_dir`), and keeps its own state (the
//! salt, the journal cursor) in a directory systemd gives root alone.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// More items than this are left out (sorted first).
pub const MAX_ITEMS: usize = 2048;
/// Accepted logins sent from one run; more are counted, not listed.
pub const MAX_ACCEPTED: usize = 64;
/// Root's own state: the salt and the journal cursor (`StateDirectory=`).
pub const ROOT_STATE_DIR: &str = "/var/lib/connlog-security";
const MAX_FILE_BYTES: u64 = 1024 * 1024;
const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_ANSWER_BYTES: u64 = 2 * 1024 * 1024;
/// A brute-force storm writes a lot; the counts say when they were cut.
const MAX_JOURNAL_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checks {
    pub firewall: Option<bool>,
    pub ssh_password_login_off: Option<bool>,
    pub ssh_root_key_only: Option<bool>,
    pub auto_updates: Option<bool>,
    pub time_sync: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Defender {
    pub name: String,
    pub active: bool,
    pub banned: Option<u32>,
    /// Whether its bans reach a firewall. Left out where that is not known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocks: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
    User,
    Admin,
    Sudoers,
    SshKey,
    SshdConfig,
    Cron,
    Unit,
    Preload,
    Suid,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Item {
    pub kind: ItemKind,
    pub id: String,
    pub hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Accepted {
    pub user: String,
    pub method: String,
    pub source: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Logins {
    /// Unix seconds: the window this run read.
    pub from: u64,
    pub to: u64,
    pub failed: u32,
    pub invalid_users: u32,
    pub failed_sources: u32,
    pub accepted: Vec<Accepted>,
    /// More accepted logins than were listed.
    pub accepted_cut: bool,
    /// The journal said more than was read: the counts are a floor.
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootReport {
    pub collected_at: u64,
    pub checks: Checks,
    pub defenders: Vec<Defender>,
    pub items: Vec<Item>,
    pub items_cut: bool,
    pub logins: Option<Logins>,
}

// ── Plain parsing, tested everywhere ───────────────────────────

/// A short hash of what something holds: 16 bytes of SHA-256, in hex.
pub fn short_hash(bytes: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
    digest.as_ref()[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let mut buffer = 0u32;
    let mut bits = 0;
    for c in text.bytes() {
        if c == b'=' {
            break;
        }
        let value = B64.iter().position(|&b| b == c)? as u32;
        buffer = (buffer << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    Some(out)
}

fn b64_encode_unpadded(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk.iter().fold(0u32, |n, &b| (n << 8) | u32::from(b)) << (8 * (3 - chunk.len()));
        for i in 0..=chunk.len() {
            out.push(B64[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

const KEY_TYPES: [&str; 5] = ["ssh-", "ecdsa-sha2-", "sk-ssh-", "sk-ecdsa-", "ssh-dss"];

/// The keys of an `authorized_keys` file: (fingerprint as `ssh-keygen -l`
/// prints it, hash of the options before the key). Comments are never read.
pub fn authorized_keys_in(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                return None;
            }
            let tokens: Vec<&str> = line.split_whitespace().collect();
            let at = tokens
                .iter()
                .position(|t| KEY_TYPES.iter().any(|k| t.starts_with(k)))?;
            let blob = b64_decode(tokens.get(at + 1)?)?;
            if blob.is_empty() {
                return None;
            }
            let digest = ring::digest::digest(&ring::digest::SHA256, &blob);
            let options = tokens[..at].join(" ");
            Some((
                format!("SHA256:{}", b64_encode_unpadded(digest.as_ref())),
                short_hash(options.as_bytes()),
            ))
        })
        .collect()
}

/// A passwd entry as the checks read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub name: String,
    pub uid: u32,
    pub home: String,
    pub shell: String,
    /// The whole line but the password field, for the item's hash.
    pub fields: String,
}

impl Account {
    /// Someone who can log in: uid 0, or a shell that is one.
    pub fn logs_in(&self) -> bool {
        const NO_LOGIN: [&str; 5] = ["nologin", "false", "sync", "halt", "shutdown"];
        self.uid == 0
            || !(self.shell.is_empty() || NO_LOGIN.iter().any(|n| self.shell.ends_with(n)))
    }
}

pub fn accounts_in(passwd: &str) -> Vec<Account> {
    passwd
        .lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() < 7 || f[0].is_empty() {
                return None;
            }
            Some(Account {
                name: f[0].to_string(),
                uid: f[2].parse().ok()?,
                home: f[5].to_string(),
                shell: f[6].to_string(),
                fields: [f[0], f[2], f[3], f[5], f[6]].join(":"),
            })
        })
        .collect()
}

/// Members of the groups that can become root: `group:member`.
pub fn admins_in(group: &str) -> Vec<String> {
    const ADMIN_GROUPS: [&str; 3] = ["sudo", "wheel", "admin"];
    group
        .lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split(':').collect();
            (f.len() >= 4 && ADMIN_GROUPS.contains(&f[0])).then(|| {
                f[3].split(',')
                    .map(str::trim)
                    .filter(|m| !m.is_empty())
                    .map(|m| format!("{}:{m}", f[0]))
                    .collect::<Vec<_>>()
            })
        })
        .flatten()
        .collect()
}

/// `sshd -T`'s answer as the two SSH checks.
pub fn ssh_checks(sshd_t: &str) -> (Option<bool>, Option<bool>) {
    let settings: BTreeMap<&str, &str> = sshd_t
        .lines()
        .filter_map(|l| l.split_once(' '))
        .map(|(k, v)| (k.trim(), v.trim()))
        .collect();
    let password = settings.get("passwordauthentication").map(|v| *v == "no");
    let kbd = settings
        .get("kbdinteractiveauthentication")
        .or_else(|| settings.get("challengeresponseauthentication"))
        .is_none_or(|v| *v == "no");
    let root = settings.get("permitrootlogin").map(|v| {
        matches!(
            *v,
            "no" | "prohibit-password" | "without-password" | "forced-commands-only"
        )
    });
    (password.map(|p| p && kbd), root)
}

/// `apt-config dump` says unattended-upgrades runs.
pub fn apt_auto_updates(dump: &str) -> bool {
    dump.lines()
        .any(|l| l.trim() == r#"APT::Periodic::Unattended-Upgrade "1";"#)
}

/// `fail2ban-client status`'s jails.
pub fn fail2ban_jails(status: &str) -> Vec<String> {
    status
        .lines()
        .find_map(|l| l.split_once("Jail list:"))
        .map(|(_, list)| {
            list.split(',')
                .map(str::trim)
                .filter(|j| {
                    !j.is_empty()
                        && j.len() <= 64
                        && j.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                })
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// What a fail2ban action blocks with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BanTool {
    Nft,
    Iptables,
    Firewalld,
    Ufw,
}

/// `fail2ban-client get <jail> actions`: the names under its heading.
pub fn fail2ban_actions(answer: &str) -> impl Iterator<Item = &str> {
    answer
        .lines()
        .skip(1)
        .flat_map(|line| line.split(','))
        .map(str::trim)
        .filter(|name| !name.is_empty())
}

/// Whether fail2ban's bans reach a firewall, from every jail's actions. It
/// runs, and counts its bans, just the same without the tool it bans with:
/// Debian 13 without nftables, or Rocky with firewalld off. `None` where an
/// action is not one of its own firewall actions, which may well block.
pub fn fail2ban_blocks<'a>(
    actions: impl Iterator<Item = &'a str>,
    works: impl Fn(BanTool) -> bool,
) -> Option<bool> {
    let mut unknown = false;
    for action in actions {
        let tool = match action {
            a if a.starts_with("nftables") => BanTool::Nft,
            a if a.starts_with("iptables") => BanTool::Iptables,
            a if a.starts_with("firewallcmd") => BanTool::Firewalld,
            a if a.starts_with("ufw") => BanTool::Ufw,
            // Tells someone, blocks nobody.
            a if a.starts_with("sendmail") || a.starts_with("mail") => continue,
            _ => {
                unknown = true;
                continue;
            }
        };
        if works(tool) {
            return Some(true);
        }
    }
    (!unknown).then_some(false)
}

/// `fail2ban-client status <jail>`'s "Currently banned".
pub fn fail2ban_banned(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|l| l.split_once("Currently banned:"))
        .and_then(|(_, n)| n.trim().parse().ok())
}

/// `cscli decisions list -o json`: an array, or `null` when there is none.
pub fn crowdsec_banned(json: &str) -> Option<u32> {
    match serde_json::from_str::<serde_json::Value>(json).ok()? {
        serde_json::Value::Null => Some(0),
        serde_json::Value::Array(a) => {
            // Each alert holds its decisions.
            let n: usize = a
                .iter()
                .map(|alert| {
                    alert
                        .get("decisions")
                        .and_then(serde_json::Value::as_array)
                        .map_or(1, Vec::len)
                })
                .sum();
            Some(n.min(u32::MAX as usize) as u32)
        }
        _ => None,
    }
}

/// What the journal's sshd lines say, before sources are hashed.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct LoginLines {
    pub failed: u32,
    pub invalid_users: u32,
    pub failed_sources: BTreeSet<String>,
    /// (user, method, source address).
    pub accepted: Vec<(String, String, String)>,
}

fn word_after<'a>(line: &'a str, marker: &str) -> Option<&'a str> {
    line.split_once(marker)?.1.split_whitespace().next()
}

/// sshd's messages (`journalctl -o cat`): accepted logins, failed
/// authentications and unknown users.
pub fn login_lines(text: &str) -> LoginLines {
    let mut out = LoginLines::default();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Accepted ") {
            let mut words = rest.split_whitespace();
            let method = words.next();
            let user = word_after(rest, " for ");
            let source = word_after(rest, " from ");
            if let (Some(method), Some(user), Some(source)) = (method, user, source) {
                out.accepted
                    .push((user.to_string(), method.to_string(), source.to_string()));
            }
        } else if line.starts_with("Failed ") {
            out.failed = out.failed.saturating_add(1);
            if let Some(source) = word_after(line, " from ") {
                out.failed_sources.insert(source.to_string());
            }
        } else if line.starts_with("Invalid user ") {
            out.invalid_users = out.invalid_users.saturating_add(1);
            if let Some(source) = word_after(line, " from ") {
                out.failed_sources.insert(source.to_string());
            }
        }
    }
    out
}

/// A source as it leaves the host: the address when shared, else a keyed
/// hash the platform can compare but never turn back into an address.
pub fn source_label(address: &str, salt: &[u8], share: bool) -> String {
    if share {
        return address.chars().take(64).collect();
    }
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, salt);
    let tag = ring::hmac::sign(&key, address.as_bytes());
    let hex: String = tag.as_ref()[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("h:{hex}")
}

/// A user or method name as it leaves the host: plain, short.
fn plain_word(word: &str) -> String {
    word.chars()
        .filter(|c| c.is_ascii_graphic())
        .take(64)
        .collect()
}

pub fn logins_of(
    lines: LoginLines,
    salt: &[u8],
    share: bool,
    from: u64,
    to: u64,
    truncated: bool,
) -> Logins {
    let accepted_cut = lines.accepted.len() > MAX_ACCEPTED;
    Logins {
        from,
        to,
        failed: lines.failed,
        invalid_users: lines.invalid_users,
        failed_sources: lines.failed_sources.len().min(u32::MAX as usize) as u32,
        accepted: lines
            .accepted
            .iter()
            .take(MAX_ACCEPTED)
            .map(|(user, method, source)| Accepted {
                user: plain_word(user),
                method: plain_word(method),
                source: source_label(source, salt, share),
            })
            .collect(),
        accepted_cut,
        truncated,
    }
}

/// Sort, de-duplicate and cap the items, saying when some were left out.
pub fn finish_items(mut items: Vec<Item>) -> (Vec<Item>, bool) {
    items.sort();
    items.dedup_by(|a, b| a.kind == b.kind && a.id == b.id);
    let cut = items.len() > MAX_ITEMS;
    items.truncate(MAX_ITEMS);
    (items, cut)
}

// ── Root's half, on the host ───────────────────────────────────

#[cfg(target_os = "linux")]
mod host {
    use super::super::firewall;
    use super::*;
    use crate::features::command::{answer_within, output_within};
    use std::fs;
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::Path;

    fn run(program: &str, args: &[&str]) -> Option<String> {
        output_within(program, args, COMMAND_TIMEOUT, MAX_ANSWER_BYTES)
    }

    fn exists_any(paths: &[&str]) -> Option<String> {
        paths
            .iter()
            .find(|p| Path::new(p).exists())
            .map(|p| (*p).to_string())
    }

    /// A file's bytes, at most [`MAX_FILE_BYTES`], never through a link's
    /// target outside what was asked (`symlink_metadata` first).
    fn read_capped(path: &Path) -> Option<Vec<u8>> {
        let meta = fs::symlink_metadata(path).ok()?;
        if !meta.is_file() {
            return None;
        }
        let mut out = Vec::new();
        fs::File::open(path)
            .ok()?
            .take(MAX_FILE_BYTES)
            .read_to_end(&mut out)
            .ok()?;
        Some(out)
    }

    fn file_item(kind: ItemKind, path: &Path, items: &mut Vec<Item>) {
        let meta = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(_) => return,
        };
        let hash = if meta.file_type().is_symlink() {
            fs::read_link(path)
                .map(|t| short_hash(t.as_os_str().as_encoded_bytes()))
                .unwrap_or_default()
        } else if let Some(bytes) = read_capped(path) {
            short_hash(&bytes)
        } else {
            return;
        };
        items.push(Item {
            kind,
            id: path.to_string_lossy().chars().take(256).collect(),
            hash,
        });
    }

    fn dir_entries(dir: &str) -> Vec<std::path::PathBuf> {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .map(|d| d.filter_map(|e| e.ok().map(|e| e.path())).collect())
            .unwrap_or_default();
        entries.sort();
        entries.truncate(512);
        entries
    }

    fn checks() -> Checks {
        let sshd = exists_any(&["/usr/sbin/sshd", "/usr/bin/sshd", "/sbin/sshd"]);
        let (password, root) = sshd
            .and_then(|p| run(&p, &["-T"]))
            .map_or((None, None), |out| ssh_checks(&out));

        let nft = exists_any(&["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"]);
        let iptables = exists_any(&["/usr/sbin/iptables-save", "/sbin/iptables-save"]);
        let firewall = match (nft, iptables) {
            (None, None) => None,
            (nft, iptables) => Some(
                nft.and_then(|p| run(&p, &["list", "ruleset"]))
                    .is_some_and(|r| firewall::nft_filters_input(&r))
                    || iptables
                        .and_then(|p| run(&p, &["-t", "filter"]))
                        .is_some_and(|s| firewall::iptables_filters_input(&s)),
            ),
        };

        let auto_updates = if Path::new("/usr/bin/apt-config").exists() {
            Some(
                Path::new("/usr/bin/unattended-upgrade").exists()
                    && run("/usr/bin/apt-config", &["dump"]).is_some_and(|d| apt_auto_updates(&d)),
            )
        } else if exists_any(&["/usr/bin/dnf", "/usr/bin/dnf5"]).is_some() {
            Some(
                [
                    "dnf-automatic.timer",
                    "dnf-automatic-install.timer",
                    "dnf5-automatic.timer",
                ]
                .iter()
                .any(|unit| {
                    run("systemctl", &["is-enabled", unit]).is_some_and(|s| s.trim() == "enabled")
                }),
            )
        } else {
            None
        };

        let time_sync = run("timedatectl", &["show", "-p", "NTPSynchronized", "--value"])
            .map(|s| s.trim() == "yes");

        Checks {
            firewall,
            ssh_password_login_off: password,
            ssh_root_key_only: root,
            auto_updates,
            time_sync,
        }
    }

    fn is_active(unit: &str) -> bool {
        // `is-active` exits 3 when inactive: its answer, not its status.
        answer_within("systemctl", &["is-active", unit], COMMAND_TIMEOUT, 256)
            .is_some_and(|(_, out)| out.trim() == "active")
    }

    /// Whether `tool` is here and its firewall on.
    fn ban_tool_works(tool: BanTool) -> bool {
        let find = |name: &str| {
            crate::platform::SAFE_PATH
                .split(':')
                .map(|dir| format!("{dir}/{name}"))
                .find(|path| Path::new(path).exists())
        };
        match tool {
            BanTool::Nft => find("nft").is_some(),
            BanTool::Iptables => find("iptables").is_some(),
            // Both hold rules only while their firewall is on.
            BanTool::Firewalld => is_active("firewalld"),
            BanTool::Ufw => find("ufw")
                .and_then(|ufw| run(&ufw, &["status"]))
                .is_some_and(|out| out.starts_with("Status: active")),
        }
    }

    fn defenders() -> Vec<Defender> {
        let mut out = Vec::new();
        if let Some(client) =
            exists_any(&["/usr/bin/fail2ban-client", "/usr/local/bin/fail2ban-client"])
        {
            let active = is_active("fail2ban");
            let jails = active
                .then(|| run(&client, &["status"]))
                .flatten()
                .map(|status| {
                    let mut jails = fail2ban_jails(&status);
                    jails.truncate(32);
                    jails
                });
            let banned = jails.as_ref().map(|jails| {
                jails
                    .iter()
                    .filter_map(|jail| {
                        run(&client, &["status", jail]).and_then(|s| fail2ban_banned(&s))
                    })
                    .fold(0u32, u32::saturating_add)
            });
            let blocks = jails.and_then(|jails| {
                let actions = jails
                    .iter()
                    .map(|jail| run(&client, &["get", jail, "actions"]))
                    .collect::<Option<Vec<_>>>()?;
                fail2ban_blocks(
                    actions.iter().flat_map(|a| fail2ban_actions(a)),
                    ban_tool_works,
                )
            });
            out.push(Defender {
                name: "fail2ban".into(),
                active,
                banned,
                blocks,
            });
        }
        if let Some(cscli) = exists_any(&["/usr/bin/cscli", "/usr/local/bin/cscli"]) {
            let active = is_active("crowdsec");
            let banned = active
                .then(|| run(&cscli, &["decisions", "list", "-o", "json"]))
                .flatten()
                .and_then(|json| crowdsec_banned(&json));
            out.push(Defender {
                name: "crowdsec".into(),
                active,
                banned,
                blocks: None,
            });
        }
        out
    }

    fn items() -> Vec<Item> {
        let mut items = Vec::new();
        let passwd = fs::read_to_string("/etc/passwd").unwrap_or_default();
        let accounts = accounts_in(&passwd);
        for account in accounts.iter().filter(|a| a.logs_in()) {
            items.push(Item {
                kind: ItemKind::User,
                id: account.name.clone(),
                hash: short_hash(account.fields.as_bytes()),
            });
            if account.home.starts_with('/') && account.home != "/" {
                for name in ["authorized_keys", "authorized_keys2"] {
                    let path = Path::new(&account.home).join(".ssh").join(name);
                    if let Some(bytes) = read_capped(&path) {
                        for (fingerprint, options) in
                            authorized_keys_in(&String::from_utf8_lossy(&bytes))
                        {
                            items.push(Item {
                                kind: ItemKind::SshKey,
                                id: format!("{}:{fingerprint}", account.name),
                                hash: options,
                            });
                        }
                    }
                }
            }
        }
        for admin in admins_in(&fs::read_to_string("/etc/group").unwrap_or_default()) {
            items.push(Item {
                kind: ItemKind::Admin,
                id: admin,
                hash: String::new(),
            });
        }
        file_item(ItemKind::Sudoers, Path::new("/etc/sudoers"), &mut items);
        for path in dir_entries("/etc/sudoers.d") {
            file_item(ItemKind::Sudoers, &path, &mut items);
        }
        file_item(
            ItemKind::SshdConfig,
            Path::new("/etc/ssh/sshd_config"),
            &mut items,
        );
        for path in dir_entries("/etc/ssh/sshd_config.d") {
            file_item(ItemKind::SshdConfig, &path, &mut items);
        }
        for file in ["/etc/crontab", "/etc/anacrontab"] {
            file_item(ItemKind::Cron, Path::new(file), &mut items);
        }
        for dir in [
            "/etc/cron.d",
            "/etc/cron.hourly",
            "/etc/cron.daily",
            "/etc/cron.weekly",
            "/etc/cron.monthly",
            "/var/spool/cron/crontabs",
            "/var/spool/cron",
        ] {
            for path in dir_entries(dir) {
                file_item(ItemKind::Cron, &path, &mut items);
            }
        }
        for dir in ["/etc/systemd/system", "/usr/local/lib/systemd/system"] {
            for path in dir_entries(dir) {
                let is_dir = fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir());
                if is_dir {
                    // `<target>.wants/` links (what is enabled) and `<unit>.d/` drop-ins.
                    for inner in dir_entries(&path.to_string_lossy()) {
                        file_item(ItemKind::Unit, &inner, &mut items);
                    }
                } else {
                    file_item(ItemKind::Unit, &path, &mut items);
                }
            }
        }
        file_item(
            ItemKind::Preload,
            Path::new("/etc/ld.so.preload"),
            &mut items,
        );
        for dir in [
            "/usr/bin",
            "/usr/sbin",
            "/usr/local/bin",
            "/usr/local/sbin",
            "/bin",
            "/sbin",
            "/tmp",
            "/var/tmp",
            "/dev/shm",
        ] {
            // /bin and /sbin are links to /usr's on a merged system: once.
            if fs::symlink_metadata(dir).is_ok_and(|m| m.file_type().is_symlink()) {
                continue;
            }
            let Ok(entries) = fs::read_dir(dir) else {
                continue;
            };
            for entry in entries.flatten().take(20_000) {
                let Ok(meta) = entry.metadata() else { continue };
                if meta.is_file() && meta.permissions().mode() & 0o6000 != 0 {
                    items.push(Item {
                        kind: ItemKind::Suid,
                        id: entry.path().to_string_lossy().chars().take(256).collect(),
                        hash: String::new(),
                    });
                }
            }
        }
        items
    }

    /// Root's salt: made once, kept in root's own state directory.
    fn salt(dir: &Path) -> Vec<u8> {
        let path = dir.join("salt");
        if let Ok(bytes) = fs::read(&path) {
            if bytes.len() == 32 {
                return bytes;
            }
        }
        let mut fresh = [0u8; 32];
        let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut fresh);
        let _ = fs::write(&path, fresh);
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        fresh.to_vec()
    }

    fn logins(dir: &Path, share: bool, now: u64) -> Option<Logins> {
        let journalctl = exists_any(&["/usr/bin/journalctl", "/bin/journalctl"])?;
        let cursor = dir.join("journal.cursor");
        let last_run = dir.join("last-run");
        let from = fs::read_to_string(&last_run)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|t| *t < now && now - *t < 24 * 3600)
            .unwrap_or(now.saturating_sub(15 * 60));
        let cursor_arg = format!("--cursor-file={}", cursor.display());
        let since = format!("--since=@{from}");
        let mut args = vec!["--no-pager", "-q", "-o", "cat", cursor_arg.as_str()];
        if !cursor.exists() {
            args.push(since.as_str());
        }
        args.extend(["_COMM=sshd", "+", "_COMM=sshd-session"]);
        let (_, text) = answer_within(
            &journalctl,
            &args,
            Duration::from_secs(120),
            MAX_JOURNAL_BYTES,
        )?;
        let truncated = text.len() as u64 >= MAX_JOURNAL_BYTES;
        let _ = fs::write(&last_run, now.to_string());
        Some(logins_of(
            login_lines(&text),
            &salt(dir),
            share,
            from,
            now,
            truncated,
        ))
    }

    pub fn collect(share_login_sources: bool) -> anyhow::Result<()> {
        if !crate::platform::is_admin() {
            anyhow::bail!("collect-security runs as root, from connlog-agent-security.service");
        }
        let root_dir = Path::new(ROOT_STATE_DIR);
        if !root_dir.is_dir() {
            fs::create_dir_all(root_dir)?;
            fs::set_permissions(root_dir, fs::Permissions::from_mode(0o700))?;
        }
        // Never a directory anyone else owns or can write: what is in it is trusted.
        let meta = fs::symlink_metadata(root_dir)?;
        if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            anyhow::bail!("{ROOT_STATE_DIR} is not root's alone");
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let (items, items_cut) = finish_items(items());
        let report = RootReport {
            collected_at: now,
            checks: checks(),
            defenders: defenders(),
            items,
            items_cut,
            logins: logins(root_dir, share_login_sources, now),
        };
        let body = serde_json::to_vec(&report)?;
        crate::features::postmortem::write_owned_like_dir(
            &super::super::agent_state_dir(),
            super::super::FILE,
            &body,
        )?;
        Ok(())
    }
}

/// `connlog-agent collect-security` (root, from `connlog-agent-security.service`).
#[cfg(target_os = "linux")]
pub fn run_collect(share_login_sources: bool) -> anyhow::Result<()> {
    host::collect(share_login_sources)
}

#[cfg(not(target_os = "linux"))]
pub fn run_collect(_share_login_sources: bool) -> anyhow::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints_are_openssh_s_and_comments_are_never_read() {
        // OpenSSH's fingerprint: SHA-256 of the decoded key blob, base64
        // without padding. The comment carries an address and is never read.
        let key = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
        let keys = authorized_keys_in(&format!(
            "# a comment\n\nssh-ed25519 {key} someone@example.com\ncommand=\"/bin/backup\",no-pty ssh-ed25519 {key} backup\nnot a key\n"
        ));
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0].0, keys[1].0);
        assert!(keys[0].0.starts_with("SHA256:"));
        assert_eq!(keys[0].0.len(), "SHA256:".len() + 43);
        assert_ne!(keys[0].1, keys[1].1, "options change the hash");
        let digest = ring::digest::digest(&ring::digest::SHA256, &b64_decode(key).unwrap());
        assert_eq!(
            keys[0].0,
            format!("SHA256:{}", b64_encode_unpadded(digest.as_ref()))
        );
    }

    #[test]
    fn base64_round_trips() {
        for bytes in [&b""[..], b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar"] {
            let encoded = b64_encode_unpadded(bytes);
            assert_eq!(b64_decode(&encoded).unwrap(), bytes);
        }
        assert_eq!(b64_encode_unpadded(b"foobar"), "Zm9vYmFy");
        assert_eq!(b64_decode("Zm9vYg==").unwrap(), b"foob");
        assert!(b64_decode("not*base64").is_none());
    }

    #[test]
    fn login_users_and_admins() {
        let accounts = accounts_in(
            "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nsync:x:4:65534:sync:/bin:/bin/sync\nmartijn:x:1000:1000::/home/martijn:/bin/zsh\nbroken\n",
        );
        let in_: Vec<&str> = accounts
            .iter()
            .filter(|a| a.logs_in())
            .map(|a| a.name.as_str())
            .collect();
        assert_eq!(in_, ["root", "martijn"]);
        assert_eq!(
            admins_in("sudo:x:27:martijn,deploy\nwheel:x:10:\nusers:x:100:martijn\n"),
            ["sudo:martijn", "sudo:deploy"]
        );
    }

    #[test]
    fn ssh_checks_read_the_effective_settings() {
        let strict = "port 22\npasswordauthentication no\nkbdinteractiveauthentication no\npermitrootlogin prohibit-password\n";
        assert_eq!(ssh_checks(strict), (Some(true), Some(true)));
        let loose = "passwordauthentication yes\npermitrootlogin yes\n";
        assert_eq!(ssh_checks(loose), (Some(false), Some(false)));
        let kbd =
            "passwordauthentication no\nkbdinteractiveauthentication yes\npermitrootlogin no\n";
        assert_eq!(ssh_checks(kbd), (Some(false), Some(true)));
        assert_eq!(ssh_checks(""), (None, None));
    }

    #[test]
    fn a_fail2ban_that_cannot_ban_does_not_block() {
        let actions = |answer| fail2ban_actions(answer).collect::<Vec<_>>();
        assert_eq!(
            actions("The jail sshd has the following actions:\nnftables, sendmail-whois\n"),
            ["nftables", "sendmail-whois"]
        );
        assert!(actions("No actions for jail sshd\n").is_empty());

        let blocks = |names: &[&str], tools: &[BanTool]| {
            fail2ban_blocks(names.iter().copied(), |t| tools.contains(&t))
        };
        assert_eq!(blocks(&["nftables"], &[BanTool::Nft]), Some(true));
        assert_eq!(blocks(&["nftables", "sendmail"], &[]), Some(false));
        assert_eq!(
            blocks(&["firewallcmd-rich-rules"], &[BanTool::Nft]),
            Some(false)
        );
        assert_eq!(
            blocks(&["iptables-multiport", "ufw"], &[BanTool::Ufw]),
            Some(true)
        );
        // Not one of fail2ban's firewall actions: not known.
        assert_eq!(blocks(&["nftables", "cloudflare"], &[]), None);
        // No jail, nobody to ban.
        assert_eq!(blocks(&[], &[BanTool::Nft]), Some(false));
    }

    #[test]
    fn unattended_upgrades_and_defenders() {
        assert!(apt_auto_updates("APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n"));
        assert!(!apt_auto_updates(
            "APT::Periodic::Unattended-Upgrade \"0\";\n"
        ));
        let status = "Status\n|- Number of jail:\t2\n`- Jail list:\tsshd, nginx-http-auth\n";
        assert_eq!(fail2ban_jails(status), ["sshd", "nginx-http-auth"]);
        assert_eq!(fail2ban_jails("`- Jail list:\tsshd, $(rm)\n"), ["sshd"]);
        assert_eq!(fail2ban_banned("|  |- Currently banned:\t3\n"), Some(3));
        assert_eq!(crowdsec_banned("null"), Some(0));
        assert_eq!(
            crowdsec_banned(r#"[{"decisions":[{},{}]},{"decisions":[{}]}]"#),
            Some(3)
        );
        assert_eq!(crowdsec_banned("oops"), None);
    }

    const JOURNAL: &str =
        "Accepted publickey for root from 192.0.2.10 port 51234 ssh2: ED25519 SHA256:abc
Failed password for invalid user admin from 198.51.100.7 port 4022 ssh2
Invalid user admin from 198.51.100.7 port 4022
Failed password for martijn from 203.0.113.9 port 1022 ssh2
Accepted password for martijn from 192.0.2.11 port 60000 ssh2
Connection closed by 198.51.100.7 port 4022 [preauth]
";

    #[test]
    fn the_journal_s_logins_are_counted_and_sources_hashed() {
        let lines = login_lines(JOURNAL);
        assert_eq!(lines.failed, 2);
        assert_eq!(lines.invalid_users, 1);
        assert_eq!(lines.failed_sources.len(), 2);
        let logins = logins_of(lines, b"salt", false, 100, 200, false);
        assert_eq!(logins.accepted.len(), 2);
        assert_eq!(logins.accepted[0].user, "root");
        assert_eq!(logins.accepted[0].method, "publickey");
        assert!(logins.accepted[0].source.starts_with("h:"));
        assert!(!logins.accepted[0].source.contains("192.0.2"));
        assert_eq!(
            logins.accepted[0].source,
            source_label("192.0.2.10", b"salt", false),
            "the same source, the same label"
        );
        assert_ne!(
            logins.accepted[0].source,
            source_label("192.0.2.10", b"other", false)
        );
        let shared = logins_of(login_lines(JOURNAL), b"salt", true, 100, 200, false);
        assert_eq!(shared.accepted[1].source, "192.0.2.11");
    }

    #[test]
    fn items_are_sorted_unique_and_capped() {
        let item = |kind, id: &str| Item {
            kind,
            id: id.into(),
            hash: String::new(),
        };
        let (items, cut) = finish_items(vec![
            item(ItemKind::Unit, "b"),
            item(ItemKind::User, "a"),
            item(ItemKind::Unit, "b"),
        ]);
        assert_eq!(
            items,
            vec![item(ItemKind::User, "a"), item(ItemKind::Unit, "b")]
        );
        assert!(!cut);
        let many: Vec<Item> = (0..MAX_ITEMS + 5)
            .map(|i| item(ItemKind::Suid, &format!("{i:06}")))
            .collect();
        let (items, cut) = finish_items(many);
        assert_eq!(items.len(), MAX_ITEMS);
        assert!(cut);
    }
}
