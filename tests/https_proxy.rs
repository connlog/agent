//! The agent reaches the platform through a standard HTTPS proxy when
//! `HTTPS_PROXY` is set, as the docs promise for servers with no direct
//! internet access (agent.conf on Linux and FreeBSD, the container's
//! environment in Docker).
//!
//! This guards the promise, not reqwest: a `.no_proxy()` added to the
//! platform client, or a client builder that stops reading the environment,
//! would silently cut off every agent installed behind a proxy. The test runs
//! the real binary against a listener that plays the proxy, reads the CONNECT
//! line and hangs up, so nothing ever leaves the machine.

use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

/// Every spelling of the proxy variables a developer's or CI's environment
/// may already carry; the test sets its own and nothing else may leak in.
const PROXY_VARS: &[&str] = &[
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "ALL_PROXY",
    "all_proxy",
    "NO_PROXY",
    "no_proxy",
];

#[test]
fn platform_requests_tunnel_through_https_proxy() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind the stand-in proxy");
    let port = listener.local_addr().unwrap().port();

    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        if let Ok((stream, _)) = listener.accept() {
            let mut line = String::new();
            let _ = BufReader::new(&stream).read_line(&mut line);
            let _ = tx.send(line);
            // Dropping the stream refuses the tunnel: the agent fails, offline.
        }
    });

    let mut command = Command::new(env!("CARGO_BIN_EXE_connlog-agent"));
    for var in PROXY_VARS {
        command.env_remove(var);
    }
    let status = command
        .args(["diagnostics", "check-config"])
        .env("HTTPS_PROXY", format!("http://127.0.0.1:{port}"))
        .env("CONNLOG_TOKEN", "agent_proxy_test")
        .env_remove("CONNLOG_PLATFORM_URL")
        .env_remove("CONNLOG_ENDPOINT")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("run connlog-agent");

    let line = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("the agent never connected to HTTPS_PROXY");
    assert!(
        line.starts_with("CONNECT connlog.com:443 "),
        "expected a CONNECT tunnel to the platform, got {line:?}"
    );
    assert!(!status.success(), "the refused tunnel must fail the fetch");
}
