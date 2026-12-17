//! The agent's word that root is removing it from this host, sent just
//! before its files go (`POST /api/agents/uninstall`, 1.43+).
//!
//! Without it the platform sees a server that stopped reporting, marks it
//! down and alerts someone about a removal that person made. With it the
//! server becomes Uninstalled: no alert, its open incident closed, and the
//! console offers the command to put the agent back.
//!
//! Best-effort: nothing here stops a removal. No token, no network, a
//! platform that refuses: the removal goes ahead and says so, and the
//! server can be marked uninstalled in the console instead. The console's
//! own remote uninstall sends nothing: the platform asked for it.
//!
//! The format is held to `packages/agent-protocol/fixtures/uninstall-notices.json`.

use serde::Serialize;

use crate::http::{ApiClient, ApiError};

pub const FORMAT_VERSION: u32 = 1;

/// Who is removing the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    /// `connlog-agent uninstall`.
    Command,
    /// The FreeBSD package being deleted (not upgraded).
    Package,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UninstallNotice {
    pub version: u32,
    pub source: Source,
}

impl UninstallNotice {
    pub fn new(source: Source) -> Self {
        Self {
            version: FORMAT_VERSION,
            source,
        }
    }
}

/// How telling the platform went, for the person running the removal.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The server is Uninstalled in the console now.
    Told,
    /// It already was (a second run, or a remote uninstall before).
    AlreadyKnown,
    /// The platform was not told, and why.
    NotTold(String),
}

impl Outcome {
    /// One line for the terminal.
    pub fn line(&self) -> String {
        match self {
            Outcome::Told => {
                "  Told ConnLog: the server shows as Uninstalled, with no alert".into()
            }
            Outcome::AlreadyKnown => "  ConnLog already shows the server as Uninstalled".into(),
            Outcome::NotTold(why) => format!(
                "  Could not tell ConnLog ({why}). To stop its down alert, open the server in \
                 ConnLog and choose Mark as uninstalled."
            ),
        }
    }
}

/// The settings the removal reads from agent.conf: the token, and where and
/// how ConnLog is reached. Values already in the environment win, as they
/// would for the service.
pub struct Settings {
    pub token: Option<String>,
    pub endpoint: String,
}

/// Read the settings from `conf` (agent.conf's contents, when there is one),
/// putting a proxy it names into this process's environment, where the HTTP
/// client looks for one. Called from a short-lived root command, before any
/// thread is started.
pub fn settings_from_conf(conf: Option<&str>, default_endpoint: &str) -> Settings {
    let from = |key: &str| {
        std::env::var(key)
            .ok()
            .filter(|v| !v.trim().is_empty())
            .or_else(|| conf.and_then(|c| crate::install::conf_value(c, key)))
            .filter(|v| !v.trim().is_empty())
    };
    for key in ["HTTPS_PROXY", "NO_PROXY"] {
        if std::env::var_os(key).is_none() {
            if let Some(value) = from(key) {
                std::env::set_var(key, value);
            }
        }
    }
    Settings {
        token: from("CONNLOG_TOKEN"),
        endpoint: from("CONNLOG_PLATFORM_URL").unwrap_or_else(|| default_endpoint.to_string()),
    }
}

/// Tell the platform. Never fails: the answer is what to print.
pub fn tell(settings: &Settings, source: Source) -> Outcome {
    let Some(token) = settings.token.clone() else {
        return Outcome::NotTold("no token in agent.conf".into());
    };
    let client = match ApiClient::new(settings.endpoint.clone(), token) {
        Ok(client) => client,
        Err(e) => return Outcome::NotTold(format!("{e:#}")),
    };
    match client.send_uninstall_notice(&UninstallNotice::new(source)) {
        Ok(()) => Outcome::Told,
        Err(ApiError::Decommissioned) => Outcome::AlreadyKnown,
        Err(e) => Outcome::NotTold(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = protocol_fixture!("uninstall-notices.json");

    #[test]
    fn encodes_as_the_fixture() {
        let fixture: serde_json::Value = serde_json::from_str(FIXTURE).unwrap();
        for case in fixture["encodes"].as_array().unwrap() {
            let source = match case["source"].as_str().unwrap() {
                "command" => Source::Command,
                "package" => Source::Package,
                other => panic!("fixture source the agent does not send: {other}"),
            };
            assert_eq!(
                serde_json::to_value(UninstallNotice::new(source)).unwrap(),
                case["upload"]
            );
        }
    }

    #[test]
    fn reads_the_token_and_address_from_the_conf() {
        // Only keys the test environment does not set.
        let conf =
            "CONNLOG_TOKEN=\"agent_abc\"\nCONNLOG_PLATFORM_URL=\"https://canary.connlog.com\"\n";
        if std::env::var_os("CONNLOG_TOKEN").is_some()
            || std::env::var_os("CONNLOG_PLATFORM_URL").is_some()
        {
            return;
        }
        let settings = settings_from_conf(Some(conf), "https://connlog.com");
        assert_eq!(settings.token.as_deref(), Some("agent_abc"));
        assert_eq!(settings.endpoint, "https://canary.connlog.com");
    }

    #[test]
    fn without_a_token_it_says_so_and_sends_nothing() {
        let settings = Settings {
            token: None,
            endpoint: "https://connlog.invalid".into(),
        };
        assert_eq!(
            tell(&settings, Source::Command),
            Outcome::NotTold("no token in agent.conf".into())
        );
    }
}
