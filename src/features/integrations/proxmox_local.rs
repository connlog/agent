//! `integration add <name> --local`: on a Proxmox VE node, make the
//! read-only user and API token the integration reads with, instead of
//! having root make them by hand and paste the secret.
//!
//! Everything here is run by root, from the command line, once. The agent's
//! service never runs `pveum`: it is left holding the token, which can read
//! and change nothing (`PVEAuditor`). What is made is one user, one access
//! rule and one token; no guest, storage or network setting is touched.
//!
//! Users and tokens are the cluster's, not the node's, so the token is named
//! after the node: a second node's `--local` adds its own beside the first.

use std::path::Path;
use std::process::Command;

use anyhow::{bail, Context, Result};

/// The user every node's token belongs to. In Proxmox's own realm: it has no
/// password and cannot log in, only its tokens can be used.
pub const USER: &str = "connlog@pve";
/// Read everything, change nothing; Proxmox's own role.
pub const ROLE: &str = "PVEAuditor";
/// Where the node's own API answers.
pub const URL: &str = "https://127.0.0.1:8006";
const TOKEN_PREFIX: &str = "node-";
/// Fixed places, never `$PATH`: this runs as root.
const PVEUM: [&str; 2] = ["/usr/sbin/pveum", "/usr/bin/pveum"];
/// `/etc/pve/local` links to `nodes/<this node>`.
const LOCAL_LINK: &str = "/etc/pve/local";

/// Runs `pveum` with these arguments and gives what it printed.
pub trait Pveum {
    fn run(&self, args: &[&str]) -> Result<String>;
}

/// The node's own `pveum`.
pub struct Installed(&'static str);

impl Installed {
    /// None on a host that is not a Proxmox VE node.
    pub fn find() -> Option<Self> {
        PVEUM
            .into_iter()
            .find(|path| Path::new(path).is_file())
            .map(Self)
    }
}

impl Pveum for Installed {
    fn run(&self, args: &[&str]) -> Result<String> {
        let output = Command::new(self.0)
            .args(args)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("LC_ALL", "C")
            .output()
            .with_context(|| format!("Could not run {}", self.0))?;
        if !output.status.success() {
            let said = String::from_utf8_lossy(&output.stderr);
            bail!("pveum {}: {}", args.join(" "), said.trim());
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

/// The token's name for a node: Proxmox wants a letter first, then letters,
/// digits, `.`, `-` and `_`. A node's name is a hostname, so only the first
/// rule needs the prefix; anything else is replaced rather than refused.
pub fn token_name(node: &str) -> String {
    let clean: String = node
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .take(48)
        .collect();
    format!("{TOKEN_PREFIX}{clean}")
}

/// `connlog@pve!node-pve1`
pub fn token_id(node: &str) -> String {
    format!("{USER}!{}", token_name(node))
}

/// This node's name, as Proxmox knows it.
pub fn node_name() -> Result<String> {
    let name = std::fs::read_link(LOCAL_LINK)
        .ok()
        .and_then(|target| target.file_name().map(|n| n.to_string_lossy().into_owned()))
        .or_else(|| {
            std::fs::read_to_string("/proc/sys/kernel/hostname")
                .ok()
                .map(|h| h.trim().split('.').next().unwrap_or_default().to_string())
        })
        .filter(|n| !n.is_empty())
        .context("Could not tell this node's name")?;
    Ok(name)
}

/// Whether one of the ids in a `pveum … list --output-format json` answer is `wanted`.
fn listed(json: &str, key: &str, wanted: &str) -> Result<bool> {
    let rows: Vec<serde_json::Value> =
        serde_json::from_str(json.trim()).context("pveum printed something that is not a list")?;
    Ok(rows
        .iter()
        .any(|row| row.get(key).and_then(|v| v.as_str()) == Some(wanted)))
}

/// What `--dry-run` prints: every command that could run, in order.
pub fn plan(node: &str) -> Vec<String> {
    let token = token_name(node);
    vec![
        format!("pveum user add {USER}    (only if it does not exist yet)"),
        format!("pveum acl modify / --users {USER} --roles {ROLE}"),
        format!("pveum user token remove {USER} {token}    (only if this node already has one)"),
        format!("pveum user token add {USER} {token} --privsep 0"),
    ]
}

/// Makes the user (if missing), gives it the read-only role, and makes this
/// node's token afresh. Gives the token's secret, which Proxmox shows once.
pub fn create(pveum: &dyn Pveum, node: &str) -> Result<String> {
    let token = token_name(node);
    let users = pveum.run(&["user", "list", "--output-format", "json"])?;
    if !listed(&users, "userid", USER)? {
        pveum.run(&["user", "add", USER, "--comment", "ConnLog agent, read-only"])?;
        println!("Created the Proxmox user {USER}.");
    }
    pveum.run(&["acl", "modify", "/", "--users", USER, "--roles", ROLE])?;
    let tokens = pveum.run(&["user", "token", "list", USER, "--output-format", "json"])?;
    if listed(&tokens, "tokenid", &token)? {
        // Its secret was shown once and cannot be read again: a new one replaces it.
        pveum.run(&["user", "token", "remove", USER, &token])?;
    }
    let made = pveum.run(&[
        "user",
        "token",
        "add",
        USER,
        &token,
        "--privsep",
        "0",
        "--comment",
        "ConnLog agent on this node",
        "--output-format",
        "json",
    ])?;
    let secret = serde_json::from_str::<serde_json::Value>(made.trim())
        .ok()
        .and_then(|v| v.get("value").and_then(|s| s.as_str()).map(str::to_string))
        .filter(|s| !s.is_empty() && !s.chars().any(|c| c.is_control() || c.is_whitespace()))
        .context("pveum made the token but did not print its secret")?;
    println!("Created the read-only token {USER}!{token} ({ROLE}).");
    Ok(secret)
}

/// Whether a token id is one `--local` made, and for which token name.
pub fn made_here(token_id: &str) -> Option<&str> {
    token_id
        .strip_prefix(USER)?
        .strip_prefix('!')
        .filter(|name| name.starts_with(TOKEN_PREFIX))
}

/// Takes this node's token away again, and the user with it once no node's
/// token is left. Says what it did; a failure is the caller's to report.
pub fn delete(pveum: &dyn Pveum, token: &str) -> Result<()> {
    let tokens = pveum.run(&["user", "token", "list", USER, "--output-format", "json"])?;
    if listed(&tokens, "tokenid", token)? {
        pveum.run(&["user", "token", "remove", USER, token])?;
        println!("Removed the Proxmox token {USER}!{token}.");
    }
    let left = pveum.run(&["user", "token", "list", USER, "--output-format", "json"])?;
    let rows: Vec<serde_json::Value> = serde_json::from_str(left.trim()).unwrap_or_default();
    if rows.is_empty() {
        pveum.run(&["user", "delete", USER])?;
        println!("Removed the Proxmox user {USER}: no node uses it any more.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    /// Answers by the command's first words, and keeps what was run.
    struct Fake {
        users: &'static str,
        tokens: RefCell<Vec<&'static str>>,
        ran: RefCell<Vec<String>>,
    }

    impl Fake {
        fn new(users: &'static str, tokens: &[&'static str]) -> Self {
            Self {
                users,
                tokens: RefCell::new(tokens.to_vec()),
                ran: RefCell::new(Vec::new()),
            }
        }
        fn ran(&self) -> Vec<String> {
            self.ran.borrow().clone()
        }
    }

    impl Pveum for Fake {
        fn run(&self, args: &[&str]) -> Result<String> {
            self.ran.borrow_mut().push(args.join(" "));
            Ok(match args {
                ["user", "list", ..] => self.users.to_string(),
                ["user", "token", "list", ..] => {
                    let rows: Vec<String> = self
                        .tokens
                        .borrow()
                        .iter()
                        .map(|t| format!(r#"{{"tokenid":"{t}","privsep":0}}"#))
                        .collect();
                    format!("[{}]", rows.join(","))
                }
                ["user", "token", "remove", _, name] => {
                    self.tokens.borrow_mut().retain(|t| t != name);
                    String::new()
                }
                ["user", "token", "add", ..] => {
                    r#"{"full-tokenid":"connlog@pve!node-pve1","info":{"privsep":"0"},"value":"0a1b2c3d-secret"}"#
                        .to_string()
                }
                _ => String::new(),
            })
        }
    }

    const NO_USER: &str = r#"[{"userid":"root@pam","enable":1}]"#;
    const WITH_USER: &str = r#"[{"userid":"root@pam"},{"userid":"connlog@pve"}]"#;

    #[test]
    fn names_the_token_after_the_node() {
        assert_eq!(token_id("pve1"), "connlog@pve!node-pve1");
        // A hostname may start with a digit; a token's name may not.
        assert_eq!(token_name("9lives"), "node-9lives");
        assert_eq!(token_name("a b;c"), "node-abc");
    }

    #[test]
    fn makes_the_user_the_rule_and_the_token_on_a_node_that_has_none() {
        let fake = Fake::new(NO_USER, &[]);
        assert_eq!(create(&fake, "pve1").unwrap(), "0a1b2c3d-secret");
        let ran = fake.ran();
        assert!(ran.iter().any(|c| c.starts_with("user add connlog@pve")));
        assert!(ran.contains(&"acl modify / --users connlog@pve --roles PVEAuditor".to_string()));
        assert!(!ran.iter().any(|c| c.starts_with("user token remove")));
        assert!(ran
            .iter()
            .any(|c| c.starts_with("user token add connlog@pve node-pve1 --privsep 0")));
    }

    #[test]
    fn keeps_the_user_and_replaces_only_this_nodes_token() {
        let fake = Fake::new(WITH_USER, &["node-pve1", "node-pve2"]);
        create(&fake, "pve1").unwrap();
        let ran = fake.ran();
        assert!(!ran.iter().any(|c| c.starts_with("user add")));
        assert!(ran.contains(&"user token remove connlog@pve node-pve1".to_string()));
        assert!(!ran.iter().any(|c| c.contains("node-pve2")));
    }

    #[test]
    fn removes_the_user_only_with_its_last_token() {
        let shared = Fake::new(WITH_USER, &["node-pve1", "node-pve2"]);
        delete(&shared, "node-pve1").unwrap();
        assert!(!shared.ran().iter().any(|c| c.starts_with("user delete")));

        let last = Fake::new(WITH_USER, &["node-pve1"]);
        delete(&last, "node-pve1").unwrap();
        assert!(last.ran().contains(&"user delete connlog@pve".to_string()));
    }

    #[test]
    fn knows_its_own_tokens_from_one_made_by_hand() {
        assert_eq!(made_here("connlog@pve!node-pve1"), Some("node-pve1"));
        assert_eq!(made_here("connlog@pve!collector"), None);
        assert_eq!(made_here("root@pam!node-pve1"), None);
    }

    #[test]
    fn a_dry_run_lists_every_command_and_only_those() {
        let plan = plan("pve1");
        assert_eq!(plan.len(), 4);
        assert!(plan[3].contains("user token add connlog@pve node-pve1 --privsep 0"));
    }
}
