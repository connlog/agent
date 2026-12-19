# ConnLog Agent — Architecture Reference

This document is for contributors, auditors, and security researchers. It
describes what the agent does, how it is structured, and the invariants that
must never be broken.

---

## What the agent does

The agent is a small, static binary that runs as a systemd service on Linux.
Its only job is to send authenticated heartbeats to the ConnLog platform every
~60 seconds, carrying a small set of system metrics (CPU, memory, disk, load
average, uptime).

It does nothing else but run the quick actions root registered on the host
(below). There is no log shipping, no command the platform can send, no
service discovery. The one optional outbound connection besides the
platform is to this machine's own BMC (iDRAC/iLO/OpenBMC over Redfish), when
the operator configures one, for hardware health. Host reboot and removal of
the agent can be requested from the dashboard; each is confirmed on three
consecutive heartbeats. A host can refuse remote reboot outright (see "Remote
reboot" below).

One more outbound behaviour exists only when the host opts in with a
discovery ceiling of `peers` or above in its root-only `agent.conf`
(`CONNLOG_DISCOVERY`; an older `CONNLOG_NETWORK_MAP=true` reads as `peers`):
the network map
(see "Network map" below). The agent then reports its own interface
addresses and listening TCP port numbers, and runs the capped reachability
probes the platform asks for against other opted-in hosts. Off by default.

---

## Source map

The crate root holds only what every agent process needs regardless of which
optional capabilities are in use: identity, config, the wire protocol, and
transport. Everything bolt-on lives under `features/`; the self-update
subsystem gets its own `update/` directory because it is the single
highest-blast-radius code path in the agent (see "What must never be broken"
below) and is easiest to review in isolation.

```
src/
  main.rs         — CLI parsing, main loop, back-off/retry, heartbeat send

  # Core plumbing — the minimum an agent needs to authenticate, resolve
  # where to send heartbeats, speak the wire protocol, and transport them.
  config.rs       — Clap Config; reads CONNLOG_TOKEN, CONNLOG_PLATFORM_URL
  defaults.rs     — Shared constants (endpoint, backoff durations)
  endpoint_assignment.rs — V1 heartbeat endpoint assignment: fetch, validate
                    (trusted-domain allowlist), apply, refresh cadence
  heartbeat.rs    — Wire types: HeartbeatPayload, HeartbeatResponse, AgentConfig
  http.rs         — ApiClient (heartbeat POST, config GET); encode_heartbeat;
                    per-attempt telemetry recording + error classification
  identity.rs     — X-Machine-Id derivation (SHA-256 of /etc/machine-id)

  simulation.rs   — In-process HTTP mock used by tests (no network required);
                    spans core, features, and update, so it stays at the root

  features/       — Optional, bolt-on capabilities. None of these are
                    required for the agent to heartbeat, and each degrades
                    independently without affecting delivery.
    metrics.rs             — MetricsCollector wrapping sysinfo; panic-isolated collect()
    series/                — The extended metrics, once a minute (Linux; FreeBSD: net only):
      mod.rs                 catalog, bounds, encoder, the uploader thread
      net.rs                 per interface, from /proc/net/dev (FreeBSD: getifaddrs)
      disk.rs                per mount (statvfs) and per device (/proc/diskstats)
      mem.rs                 available memory and swap, from /proc/meminfo
    quick_actions.rs       — Remote dashboard action registry, execution, polling
    action_cli.rs          — `connlog-agent action ...` CLI surface for quick actions
    heartbeat_telemetry.rs — Bounded persistent heartbeat delivery diagnostics:
                              record/load/summarize/render + correlation-id
                              generation; backs `diagnostics heartbeats`
    bmc.rs                 — Optional BMC hardware health poller (Dell iDRAC /
                              HPE iLO / OpenBMC via Redfish): system health,
                              storage, fans, temps, PSUs; own thread + clients
    remote_reboot.rs       — What became of a remote reboot: the attempt record
                              across the reboot, X-Reboot-State reports
    discovery.rs           — The discovery ceiling (CONNLOG_DISCOVERY, the older
                              CONNLOG_NETWORK_MAP as peers), X-Discovery, and
                              the level the console grants (heartbeat answer)
    netlink.rs             — One unprivileged rtnetlink dump, for passive
    vlan.rs                — VLAN ids of the host's VLAN interfaces (passive)
    neighbours.rs          — The neighbour table's private entries (passive)
    trace.rs               — The path out: a TTL trace over the ping socket
                              towards the gateway and ConnLog (passive)
    connections.rs         — Observed connections from /proc/net/tcp{,6}, only when
                              the platform asks: named peers at peers, private at passive
    checks.rs              — Checks for devices without an agent (CONNLOG_CHECKS):
                              ping, TCP, HTTP(S), DNS within compiled-in caps;
                              own thread and HTTP client, X-Checks
    wake.rs                — Wake-on-LAN (CONNLOG_ALLOW_WAKE, on unless false): the
                              magic packet to each own subnet's broadcast, then a
                              watch of the address; two threads, X-Wake
    network_map.rs         — Opt-in network map: CONNLOG_NETWORK_* settings,
                              the inventory schedule, the inventory and probe
                              threads (own HTTP clients), X-Network-Map
    network_inventory.rs   — Addresses (getifaddrs), TCP listeners
                              (/proc/net/tcp{,6}), gateway (/proc/net/route,
                              /proc/net/arp); the inventory JSON
    reachability.rs        — Probe requests cut to the compiled-in caps, the
                              private-range guard, TCP and ICMP probes, results
    flight_recorder/       — The last day of the host, one record a minute:
      ring.rs                the fixed-size ring file (format, CRC, rotation)
      signals.rs             OOM kills and pressure stall readings from /proc
      history.rs             reading it back: classification, text/JSON
      mod.rs                 Recorder handle + sampler thread

  update/         — Self-update subsystem, isolated on purpose.
    mod.rs        — download → verify (SHA-256 + Ed25519) → atomic stage;
                    version compare (anti-rollback); manual `--update` path

  install/
    linux.rs      — systemd unit (embedded string), install/uninstall helpers
  platform/
    unix.rs       — Filesystem paths for Linux (installed binary, staging, markers)
    signals.rs    — SIGTERM/SIGINT → the daemon's stop flag
```

> `src/service/mod.rs` exists but is **not** part of the module tree (no `mod
> service;` anywhere) — it is dead code left over from an earlier pass, not a
> real supervision layer. Service supervision is handled by `install/` (which
> owns the systemd unit) and systemd itself. Slated for removal.

---

## Startup flow

```
main()
  ├─ Handle --status / --update / --check-config / --test-heartbeat / --emit-service
  ├─ Handle --install / --uninstall
  └─ run_agent_with_shutdown_inner()
       ├─ validate token prefix (must start with "agent_")
       ├─ ApiClient::new() — builds reqwest client, derives machine-id
       ├─ MetricsCollector::new() — initial sysinfo warmup
       ├─ fetch_config_with_retry() — up to 3 attempts, falls back to safe defaults
       ├─ take the reboot-attempt record, if any → queue its X-Reboot-State report
       └─ main loop (see Heartbeat flow)

The daemon installs SIGTERM/SIGINT handlers first (`platform/signals.rs`): a
service stop or host shutdown sets the stop flag, the loop finishes its current
step and the process exits 0. A second signal exits at once.
```

---

## Heartbeat flow

Every iteration of the main loop:

```
send_heartbeat()
  ├─ MetricsCollector::collect()    — panic-isolated; sends zeros on failure
  ├─ Apply server metrics toggles   — zero out disabled metric fields
  ├─ Build HeartbeatPayload
  ├─ encode_heartbeat()             — 32-byte LE binary frame
  └─ ApiClient::send_heartbeat()    — POST /api/agents/heartbeat
       Headers: Content-Type: application/octet-stream
                Authorization: Bearer agent_<token>
                X-Agent-Version, X-Protocol-Version, X-Config-Version
                X-Hostname, X-OS, X-Arch
                X-Machine-Id (if available)
                X-Cpu-Core-Count (logical CPUs, if known)
                X-Boot-Id (kernel boot id, if readable)
                X-Remote-Reboot: allowed | disabled (daemon only)
                X-Host-Settings: bmc=on|off,hostname=on|off,postmortem=on|off
                X-Found: proxmox=on|off (daemon only, not from the Docker image)
                                 (daemon only; on/off values, never the file)
                X-Os-Id, X-Os-Like (the distribution; daemon only, 1.23+)
                X-Os-Version, X-Os-Base-Version (1.39+; the Debian or
                                 FreeBSD under Proxmox VE or a firewall)
                X-Network-Map: enabled | disabled (daemon only)
                X-Reboot-State, X-Reboot-Message (only while a report is queued)
                X-System-Ids (hashes of the firmware UUID and serial; only on the
                              heartbeat after a response's `system_ids`, 1.35+)

On OK response:
  ├─ Reset consecutive error counters
  ├─ Check response.uninstall       — accumulate, act after 3 consecutive
  ├─ Clear the queued reboot report (the platform has it)
  ├─ Check response.reboot          — accumulate, act after 3 consecutive;
  │                                    refused at once when the host disables it
  ├─ Ignore response.quick_actions  — actions are claimed by their own poll
  ├─ Check response.update          — try_apply_update() (see Update flow)
  ├─ Check response.config_outdated — fetch new config if true
  ├─ Hand inventory_request / probe_request to the network map
  │                                    (never blocks; inert with the flag off)
  └─ Sleep jittered(interval_secs)  — +0..10% to spread fleet load (never
                                       shorter than the interval, so the
                                       plan limiter is never undershot)

On error:
  ├─ 401 Unauthorized  → linear backoff (30s + 10s/attempt, 120s cap); an
  │                       error is logged every 50 consecutive; files are
  │                       never touched — only a 410 or a confirmed
  │                       uninstall request removes anything
  ├─ 410 Gone          → immediate self-uninstall
  ├─ 423 Locked        → 5-minute backoff; do NOT uninstall
  └─ Other             → near-interval backoff for transient failures
                          (`heartbeat_error_backoff_secs`); counts toward
                          endpoint-reassignment (see below)
```

---

## Endpoint assignment flow (V1)

The agent always talks to a single **control-plane** URL (`--endpoint` /
`CONNLOG_PLATFORM_URL` / `DEFAULT_ENDPOINT`) for config, quick actions, and
the assignment lookup itself. Heartbeats are the one thing that can be
repointed at a different (regional) server — e.g. a future
`https://eu-1.connlog.com` — without any other agent behaviour changing. This
lets ConnLog migrate heartbeat traffic to regional infrastructure later with
**zero agent changes**: just rows in the platform's region table.

```
src/endpoint_assignment.rs — EndpointAssignmentState, validate_assigned_endpoint

run_agent_with_shutdown_inner()
  ├─ EndpointAssignmentState::new(&endpoint) — starts on the default
  │    {endpoint}/api/agents/heartbeat, identical to pre-V1 behaviour
  └─ main loop, every iteration:
       ├─ refresh_if_needed()  — cheap no-op unless a refresh is due:
       │    • first run
       │    • ~24h since the last check (region_check_interval,
       │      server-controlled via refreshAfterSeconds, clamped 5min..7days)
       │    • 3 consecutive transport-level heartbeat failures
       │      (NOT 401/410/423 — those are account-level, reassigning
       │      wouldn't help)
       │    └─ on refresh: GET /api/agents/endpoint-assignment (bearer auth,
       │       same as every other agent endpoint) → validate → apply
       │       (validated URL is pushed into ApiClient via
       │       set_heartbeat_endpoint, so send_heartbeat picks it up
       │       automatically — no signature changes needed)
       └─ note_heartbeat_outcome(success) — feeds the failure counter above
```

**Trust model** — `validate_assigned_endpoint` only accepts assignments that
are:
  - served over **HTTPS** (outside debug builds)
  - on a **trusted domain**: `connlog.com` (and subdomains, e.g.
    `eu-1.connlog.com`) by default, optionally extended via
    `CONNLOG_ALLOWED_ENDPOINT_DOMAINS` for self-hosted deployments
  - **not** localhost / loopback / private / link-local / unique-local
    (outside debug builds, where `--endpoint`-style overrides are allowed —
    same `cfg!(debug_assertions)` gate as the existing `--endpoint` flag)

Anything that fails validation is logged and discarded — the agent reverts to
(or stays on) `default_heartbeat_url` (`{control_url}/api/agents/heartbeat`).
A compromised or buggy assignment response can therefore only ever redirect
*heartbeat* traffic within the trusted domain set; it can never inject an
arbitrary endpoint, change agent behaviour, or grant any new capability.

Today there is no load balancer / regional infrastructure deployed — the
platform has no `HeartbeatEndpointRegion` rows, so every agent simply gets
`regionCode: null` back and keeps using the platform's own heartbeat URL.

Logging is intentionally sparse — only on actual state changes, not every
heartbeat: `Endpoint assignment fetched/changed/failed` and `Fallback
endpoint in use`.

---

## Update flow

Updates are delivered exclusively through the platform heartbeat response
(`response.update`). The agent **never** talks directly to GitHub during
the daemon update path. The platform proxies release artifacts.

```
try_apply_update(UpdateInfo)
  ├─ Guard: available=true, download_url present, signature_url present, sha256 present
  ├─ Guard: has_signing_key() — rejects unsigned builds unless force=true
  ├─ Guard: is_version_upgrade() — rejects same version and downgrades
  ├─ download_binary()     — HTTPS only, 50 MB cap, 100 KB minimum
  ├─ verify_sha256()       — must match; Err aborts the update
  ├─ download_signature()  — HTTPS only, must be exactly 64 bytes
  ├─ verify_ed25519()      — signature over SHA-256 hash; Err aborts the update
  ├─ Write staged binary   → /run/connlog/connlog-agent-new
  ├─ Write its signature   → /run/connlog/connlog-agent-new.sig
  ├─ Write update marker   → /run/connlog/.update_requested
  └─ Return Ok(true)       — caller exits with code 0
```

Before any of that, `try_apply_update` refuses when the build has no signing
key, when the offered version is not strictly higher, and when
`/var/lib/connlog/update-failed` says the same version was rejected by the
root-side step within the last day (so a rejected build is not downloaded
again on every heartbeat). The platform's `force_update` flag is logged and
changes nothing.

**Root's hold (1.26.0).** With `CONNLOG_HOLD_UPDATES=true` in the root-only
agent.conf (`config set hold-updates=on`), the heartbeat loop does not call
`try_apply_update` at all (`update::offer_is_held`): nothing is downloaded or
staged, and the offer is logged as held. The hold only skips; it changes no
check on an update that is applied. `sudo connlog-agent update` is how a held
agent moves, through the same signature and anti-rollback checks. The
platform and the running agent cannot set or lift it. The root-side
`apply-staged-update` does not read the hold: anything it installs is a
signed, strictly newer release whether or not the agent meant to stage it.

The caller (`run_agent_with_shutdown_inner`) exits cleanly on `Ok(true)`.
The systemd service is configured with `Restart=on-failure`, so a clean exit
(code 0) does NOT restart the agent. Instead, `ExecStopPost` runs as root and
completes the update atomically:

```
ExecStopPost (runs as root, +/bin/bash)
  ├─ If /run/connlog/.update_requested exists:
  │    ├─ /usr/local/bin/connlog-agent apply-staged-update   (the INSTALLED binary)
  │    │    ├─ refuse unless this build has a signing key
  │    │    ├─ read staged binary (50 MB cap) + 64-byte staged signature
  │    │    ├─ verify Ed25519 over SHA-256(staged) with the compiled-in key
  │    │    ├─ refuse unless /usr/local/bin/connlog-agent is root:root, not group/other-writable
  │    │    ├─ write verified bytes → /usr/local/bin/connlog-agent.new (0755 root:root, same fs)
  │    │    ├─ run connlog-agent.new --version; refuse unless it parses and is
  │    │    │    strictly higher than the installed version (equal = no-op)
  │    │    ├─ hard-link connlog-agent → connlog-agent.old  (rollback copy, same fs)
  │    │    ├─ rename connlog-agent.new → connlog-agent      (atomic rename())
  │    │    ├─ run the NEW binary: connlog-agent refresh-service
  │    │    │    ├─ ok    → rm connlog-agent.old, rm /var/lib/connlog/update-failed
  │    │    │    └─ fails → rename connlog-agent.old → connlog-agent (rollback)
  │    │    └─ on any failure: write /var/lib/connlog/update-failed (version, time, reason)
  │    ├─ rm update marker + staged binary + staged signature
  │    └─ systemctl start connlog-agent   (whether or not the update applied)
  ├─ If /run/connlog/.uninstall_requested exists:
  │    ├─ systemctl disable connlog-agent
  │    ├─ rm /etc/systemd/system/connlog-agent.service
  │    ├─ systemctl daemon-reload
  │    ├─ rm -rf /etc/connlog /var/lib/connlog  (token, BMC credentials, actions, diagnostics)
  │    └─ rm /usr/local/bin/connlog-agent{,.old,.new}
  └─ If /run/connlog/.reboot_requested exists:
       └─ systemctl reboot --no-block  (systemd-run fallback)
```

`/run/connlog` is writable by the service account, so the hook trusts nothing
it finds there. Only `apply-staged-update`, running from the root-owned
installed binary with its own compiled-in key, can move bytes into
`/usr/local/bin`. What the hook cannot protect against is the service account
writing the uninstall or reboot markers directly: those two requests are
signals from the agent to root by design, and an attacker who already runs as
the service account could equally stop the agent. That residual risk is
accepted and documented here.

### Updater safety invariants

These invariants must never be broken. They are pinned by tests in
`src/install/linux.rs` and `src/update/mod.rs`.

| Invariant                                              | How it is enforced                                                                                                                            |
| ------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------- |
| Current binary untouched until replacement is verified | Staged to `/run/connlog/connlog-agent-new`; `apply-staged-update` re-verifies the Ed25519 signature with the installed binary's own key before writing anything under `/usr/local/bin` |
| Root-side verification                                 | The hook never copies from `/run/connlog` itself; `install::tests::systemd_unit_update_hook_verifies_before_swapping` pins that                |
| Binary replacement is atomic                           | Verified bytes written to `connlog-agent.new` on the destination filesystem, then `rename()`; the previous binary stays as a hard link until the new one has refreshed the service |
| Failed refresh rolls back and the service starts       | `apply_staged_update_inner` renames `.old` back on a failed refresh; the hook runs `systemctl start` in every case                            |
| Service file refresh is atomic                         | Temp file written directly to `/etc/systemd/system/*.new`, then `mv` within same fs                                                           |
| SHA-256 always checked                                 | `verify_sha256()` called before `verify_ed25519()`; mismatch aborts immediately                                                               |
| Ed25519 always checked                                 | `verify_ed25519()` in the agent and again in `apply-staged-update`; there is no bypass, and a build without a key refuses every update        |
| Downgrades rejected                                    | `is_version_upgrade()` on the platform's claim in the agent, and on the version the staged binary itself reports in `apply-staged-update`     |
| Non-HTTPS URLs rejected                                | `require_https()` before every download, and `https_only_redirects()` on every hop of a redirect chain                                        |
| Release builds carry the key                           | `build.rs` fails a release-profile build without a valid `CONNLOG_SIGNING_PUBLIC_KEY` (opt-out `CONNLOG_ALLOW_UNSIGNED_BUILD=1` for local builds only); `release.yml` checks the secret before building and `scripts/sign-release.sh` checks the private key matches it |
| Oversized downloads rejected                           | 50 MB hard cap + streaming read; also a 100 KB floor (too small = suspicious)                                                                 |
| Failed update leaves agent running                     | `try_apply_update()` returns `Err` on any failure; main loop catches it, logs, and continues                                                  |
| Signing key placeholder ≠ real key                     | All-zero 64-char hex key is a sentinel; `has_signing_key()` returns false                                                                     |

---

## Remote reboot

```
response.reboot on 3 consecutive heartbeats (src/main.rs)
  ├─ CONNLOG_ALLOW_REMOTE_REBOOT not true, or the host is monitor only
  │    → report refused-disabled, never count
  ├─ installed unit lacks the hook     → report refused-unit, keep running
  ├─ write /var/lib/connlog/reboot-attempt (boot id + time)
  ├─ write /run/connlog/.reboot_requested; failure → report failed, keep running
  └─ exit 0 → ExecStopPost (root):
       ├─ agent.conf says CONNLOG_MONITOR_ONLY=true, or does not say
       │    CONNLOG_ALLOW_REMOTE_REBOOT=true → no reboot,
       │    systemctl start --no-block connlog-agent
       ├─ systemctl reboot --no-block, else systemd-run fallback
       └─ both failed → systemctl start --no-block connlog-agent

next start: take reboot-attempt
  ├─ boot id changed (or, without ids, uptime < age) → report completed
  └─ same boot                                       → report failed
```

Reports go out as `X-Reboot-State` (`completed`, `failed`, `refused-disabled`,
`refused-unit`) with an `X-Reboot-Message`, on every heartbeat until one is
accepted. The platform also settles a pending reboot on its own evidence: a
changed `X-Boot-Id`, uptime, a return from OFFLINE; it fails a request an agent
keeps beating through past `max(10 min, 5 intervals)`.

The hook re-reads the setting itself because `/run/connlog` is writable by the
service account: a compromised agent process can write the marker, but cannot
make a host that has not allowed remote reboot reboot. Remote reboot is off
unless the file says true: the hook reboots only on an explicit true (a
missing file, a missing line or any other value refuses), and the agent's
default is the same. It reads the file the way the agent does (last
assignment wins); `install::tests::reboot_hook_*` run the
hook script as systemd hands it to bash, with `systemctl` stubbed, to pin
that. No line of the hook may start with `;`: systemd drops it as a comment
even inside a continued line.

## Install / uninstall flow

### Install (`CONNLOG_TOKEN=agent_<token> install`)

1. Require root (`geteuid() == 0`) and a well-formed token (`agent_` + 64 hex)
2. Create system user `connlog-agent` (no home, no login shell)
3. Create `/etc/connlog/` (mode 0750, root:connlog-agent)
4. Write `/etc/connlog/agent.conf` (mode 0600) with `CONNLOG_TOKEN=`,
   `CONNLOG_PLATFORM_URL=` and any opt-in / BMC settings. Values with control
   characters are refused; the rest are shell-escaped before writing.
5. Copy the current binary to `/usr/local/bin/connlog-agent` (0755 root:root)
   and refuse to continue unless it is
6. Write the embedded systemd unit to `/etc/systemd/system/connlog-agent.service`
7. `systemctl daemon-reload && systemctl enable && systemctl start`

Hostname sharing is off by default. `install --expose-system-info` writes
`CONNLOG_EXPOSE_SYSTEM_INFO=true` into the same file. After install, root
changes settings with `connlog-agent config` (`set name=value ...`, or one
`enable-`/`disable-` command per setting, all through `install::conf::set`):

1. Check every value against `features::settings`, the one table of settings,
   before anything is written; a password is never taken on the command line.
2. Create `/etc/connlog` and `agent.conf` if missing; upsert the keys (an empty
   value removes its line) without touching token, URL or BMC keys; nothing is
   written or restarted when the file already says it.
3. Write the file beside itself (`.agent.conf.new`, 0600 from creation),
   fsync, rename over `agent.conf`: never half a file.
4. `systemctl restart connlog-agent`, then watch for up to 45 s: the agent's
   own heartbeat log (`heartbeat-telemetry.jsonl`) showing a heartbeat means it
   is back (a failed one blames the network and keeps the settings); a failed
   unit or a restart systemd counted means it is not.
5. Not back: put the previous file back (or remove the new one), restart on
   it, and print the journal's last lines.

On FreeBSD the same steps write `/usr/local/etc/connlog/agent.conf` (unquoted
`NAME=value`, 0640 root:connlog) and restart through `service`; there a crash
loop is unseen (`daemon -r`), so no heartbeat within 45 s means not back. In
Docker `config` changes nothing and prints the `-e` flags instead. The running
service cannot write the file (`ProtectSystem=strict`, 0600 root-only).

### Uninstall (`uninstall`)

Reverse order, most critical last:
1. `systemctl stop` → prevents resurrection
2. `systemctl disable`
3. Tell ConnLog (`features::uninstall_notice`, 1.43+): `POST /api/agents/uninstall`
   with the token from `agent.conf`, so the server becomes Uninstalled instead of
   down and alerting. After the stop (a heartbeat after the notice would read as a
   reinstall), before the config goes (it holds the token). Best-effort: the answer
   is printed and the removal goes on.
4. Remove service file
5. `systemctl daemon-reload`
6. Remove `/etc/connlog/` (includes token — security-critical)
7. Remove `/usr/local/bin/connlog-agent` **last** (we are running from it)

On FreeBSD the package's pre-deinstall stops the service and runs the hidden
`connlog-agent notify-uninstall` (step 3, `source: "package"`) when the package is
deleted; an upgrade runs the old package's pre-deinstall too, with `PKG_UPGRADE`
set, and sends nothing. The console's remote uninstall (below) sends nothing:
the platform asked for it.

The system user `connlog-agent` is deliberately preserved. Removing a user
that may own files elsewhere is a destructive irreversible action; operators
can remove it manually with `userdel connlog-agent` if desired.

### Remote uninstall (HTTP 410 / heartbeat `uninstall: true`)

- HTTP 410 (Decommissioned): the same answer on 3 consecutive heartbeats,
  asked again 30 s apart, then self-uninstall
- `uninstall: true` in heartbeat response: requires 3 consecutive confirmations
  before acting (prevents a single transient response from uninstalling)
- On a monitor-only host: never, for either (see below)
- HTTP 401 (Unauthorized): never. A rejected token is logged and retried at
  the capped backoff; a platform-side auth regression must not be able to
  remove a fleet.

Self-uninstall under systemd writes `/run/connlog/.uninstall_requested` and
exits cleanly (code 0). `ExecStopPost` performs the actual cleanup as root.

---

## Monitor only (1.34.0)

`CONNLOG_MONITOR_ONLY=true` in the root-only agent.conf
(`config set monitor-only=on`, `install --monitor-only`) is root's lock: the
agent reports and updates itself, and refuses everything the platform could
ask of the host. `features::monitor_only` holds the table. Where each refusal
lives:

| Asked for | Refused in |
| --- | --- |
| Reboot | `Config::remote_reboot_allowed` (so `X-Remote-Reboot: disabled` and `refused-disabled`), and the `ExecStopPost` hook |
| Removal by `uninstall: true` | the heartbeat loop: never counted, logged once |
| Removal by HTTP 410 | the heartbeat loop: the install is kept, the agent asks again every `DISABLED_BACKOFF_SECS` |
| Removal by a marker file | the `ExecStopPost` hook: drops the marker, starts the agent again |
| Quick actions | `ActionRunner::registry`: the empty registry, so an empty manifest is published and nothing is polled for; `ActionRunner::run` refuses again |
| Discovery | `Config::discovery_ceiling` is `off` (`X-Discovery: off`) |
| Checks | `Config::checks_enabled` is false (`X-Checks: disabled`) |
| Wake-on-LAN | `Config::wake_enabled` is false (`X-Wake: disabled`), so no thread is started |

The lock wins over every other line, and the daemon warns at startup which
ones it is ignoring. It is reported as `X-Monitor-Only: enabled|disabled` on
every heartbeat; the platform uses it only to explain a refusal and to stop
asking, never as the refusal itself. Readings, the flight recorder, updates
(under `CONNLOG_HOLD_UPDATES` as before), the hostname, last words, the BMC
poller and integrations are untouched: none of them lets the platform act on
the host.

The hook re-reads the lock for the same reason it re-reads the reboot
setting: `/run/connlog` is writable by the service account, so the markers
alone prove nothing. `sudo connlog-agent uninstall` does not go through the
hook, so root can always remove a monitor-only install; a reinstall keeps the
lock unless it says `--monitor-only=false`.
`install::tests::{reboot,uninstall}_hook_refuses_on_a_monitor_only_host` run
the hook with every path it touches moved under a scratch directory.

---

## Flight recorder

`features/flight_recorder/` keeps the last 24 hours of the host on the host, so
that after an outage there is something to say about it.

```
run_agent_with_shutdown_inner()
  ├─ Recorder::open($STATE_DIRECTORY/flight.ring)   — None → no recorder, agent runs on
  ├─ spawn_sampler()     — own thread, own MetricsCollector
  │    ├─ start record (a real sample)
  │    └─ every 60 s: sample record, flagged when the last heartbeat failed
  ├─ exit for update     → stop record, flag EXIT_UPDATE
  ├─ exit for reboot     → stop record, flag EXIT_REBOOT
  └─ SIGTERM             → StopRecordGuard: join sampler, stop record
```

| Property | Value |
| --- | --- |
| File | `/var/lib/connlog/flight.ring`, 0600, opened `O_NOFOLLOW` |
| Size | 64-byte header + 1440 × 64-byte slots = 92,224 bytes, fixed |
| Record | seq, time, the 32-byte v1 heartbeat frame, boot tag, OOM kills, pressure (cpu some, memory full, io full), kind, flags, CRC-32 |
| Rotation | slot = seq % 1440; writing the next record overwrites the oldest |
| Durability | one `write_at` + `sync_data` per record (once a minute): a power cut loses at most the record in flight; a torn slot fails its CRC and is skipped |
| Cost | one thread asleep 59.9 s a minute, a few `/proc` reads, 64 bytes written |

Safety invariants (pinned by tests in `ring.rs` and `mod.rs`):

- **A recorder failure never affects a heartbeat.** Opening or writing the ring
  only ever logs; the sampler has its own collector and thread.
- **Records never reorder.** They are placed by sequence number, not time, so a
  clock step or two records in one second change nothing.
- **The file never grows and never follows a symlink.**
- **A foreign or damaged ring is replaced, not trusted.**

### Sending it after an outage

```
heartbeat response history_request { since, until }   (after the platform saw a silence)
  └─ answer_history_request()        — once per window, at most 3 tries
       ├─ ring records from since − 10 min to until + 5 min, at most 2880
       ├─ metrics the platform config does not collect: blanked, as in a heartbeat
       ├─ upload::encode()            — application/vnd.connlog.history.v1
       └─ POST {control}/api/agents/history   (bearer, X-Machine-Id)
```

The format (`upload.rs`) sends each field only when it differs from what the previous record
predicts: a steady minute is about four bytes, a day with a reboot about 13 KB. The platform names
the cause and shows it on the agent page ("Why it went down").

### Last words (opt-in)

`CONNLOG_SHARE_POSTMORTEM=true` (off by default; `config enable-postmortem`)
turns on the one root step the recorder has:

```
ExecStartPre=-+ connlog-agent collect-postmortem     (root, before every start; `-`: never blocks it)
  ├─ not opted in                         → exit 0
  ├─ read flight.ring: only a plain file of exactly 92,224 bytes, O_NOFOLLOW
  ├─ previous boot's last record is not a stop → it ended unclean; else exit 0
  ├─ journalctl -b -1 -p warning -n 60; journalctl -b -1 -k -p err -n 30  (5 s deadline each)
  ├─ crash record (crash_record.rs): pstore backend name; dmesg* under /sys/fs/pstore and
  │    /var/lib/systemd/pstore written since the ring's last record (−120 s), plain files only
  │    (O_NOFOLLOW), 256 KB read each, the 3 KB around the first sign of trouble; or `none saved`;
  │    /sys/class/watchdog/*/bootstatus with WDIOF_CARDRESET. Read only.
  ├─ redact: bearer values, agent_ tokens, password/secret/token/apikey values; printable only; last 8 KB
  └─ write postmortem.txt: dir fd (O_DIRECTORY|O_NOFOLLOW) → openat(tmp, O_EXCL|O_NOFOLLOW, 0600)
       → fchown to the directory's owner → fsync → renameat over the name
after the next history upload: POST /api/agents/postmortem (text/plain), then delete the file
```

Security notes. The step runs as root over a directory the service account
owns, which is why it trusts nothing there: a service account that planted a
huge or linked ring gets nothing read; one that planted a link at the output
name has the link replaced, not followed (pinned by
`postmortem::tests::a_planted_link_is_replaced_never_followed`). What it can
still do is make root run `journalctl` for the previous boot and, with a
ring it wrote itself, read crash records older than that boot: kernel log
text either way, which is what the operator opted into. Redaction is best-effort pattern matching: the
opt-in is the control, and it is off by default for that reason.

`diagnostics history` (`history.rs`) reads it back and names what happened
between neighbouring records: a stop then a new boot is a clean shutdown (or
the requested reboot, when flagged), a sample then a new boot is an unclean one
(crash, power loss, hard reset), a new start on the same boot is an agent
restart, update or kill, and a run of `heartbeat failing` samples is the host up
while the platform was unreachable.

### Its own panics (Q.5)

`features/panic_report.rs`. The daemon installs a panic hook once it knows its state directory;
every panic from then on, including one a collector catches with `catch_unwind`, passes through it
before the previous hook (the default, which prints it to the journal):

```
panic → hook (never panics itself; every step's error is dropped)
  ├─ location file:line:column (compiled in), thread name, unix time
  ├─ message only from a &'static str payload; a formatted String is withheld (null)
  ├─ printable only, cut to the platform's bounds (UTF-16 units, as panics.ts counts)
  └─ <state>/last-panic.json, 0600, written whole (tmp, fsync, rename) under a lock;
       count = the unsent report's count + 1
next heartbeat that succeeds, while one waits:
  POST /api/agents/panic (application/json, bearer, X-Machine-Id)
  ├─ 2xx or a 4xx other than 429 → forgotten (a panic since keeps its own details and count)
  └─ unreachable, 5xx, 429        → kept for the next heartbeat
```

### Hardware identity (O.1)

What links a BMC a collector reads over Redfish to the server it manages
(`features/system_id.rs`). Never the values, only keyed SHA-256 hashes of the
SMBIOS UUID (in both byte orders) and serial number; a placeholder the
firmware leaves is no id.

```
ExecStartPre=-+ connlog-agent collect-system-id     (root, before every start; `-`: never blocks it)
  ├─ read /sys/class/dmi/id/product_uuid, product_serial  (root-only, 0400)
  └─ write <state dir>/system-ids: one hash a line, written as postmortem.txt is
daemon: read <state dir>/system-ids, else the firmware itself (root in a container;
        FreeBSD's kern.hostuuid, the UUID only)
heartbeat: X-System-Ids only after a response said `system_ids: true`, which the
        platform says only while the workspace reads a BMC, once a day
```

### SMART disk health (J.9, J.10)

The one root step outside the agent's service: its own unit, so the agent's
service keeps an empty capability set (`features/smart.rs`, `SMART_SERVICE`
and `SMART_TIMER` in `install/linux.rs`).

```
connlog-agent-smart.timer (every 30 min)  → connlog-agent-smart.service (root oneshot,
                                             PrivateNetwork, writes /var/lib/connlog only)
  ├─ smartctl --scan-open --json          (device paths and types, plain words only)
  ├─ smartctl --json -x -n standby -d <type> <device>   (each, 60 s, 1 MiB, at most 32)
  └─ write <state dir>/smart.json, owned like the directory (write_owned_like_dir)
daemon thread "smart": stat smart.json once a minute; on a new mtime, parse it
  and POST /api/agents/hardware-health {source: "smart"}; a failed send retries
```

Written by `install` only; `refresh-service` keeps the two files current where
they exist and never adds them, so an update adds no root timer. Uninstall
disables and removes them. Held to `fixtures/hardware-health-reports.json`.

A collector's Redfish integration (`features/integrations/redfish.rs`) walks
the BMC with the on-host poller's own walk (`bmc::walk`), so a part's key is
the same either way, and sends the managed computer's hashes beside it.

### Security report (E.1, E.2)

What is exposed on the host and what changed on it (`features/security/`).
Two halves, as SMART's: the agent reads what any user may, root's timer
the rest, and only fingerprints, counts and pass or fail answers cross.

```
connlog-agent-security.timer (every 15 min) → connlog-agent-security.service
    (root oneshot, AF_UNIX + AF_NETLINK only, ProtectHome=read-only,
     writes /var/lib/connlog and its own StateDirectory /var/lib/connlog-security)
  ├─ sshd -T, nft list ruleset | iptables-save, apt-config dump, timedatectl
  ├─ /etc/passwd, /etc/group, sudoers(.d), ~/.ssh/authorized_keys of login users,
  │    sshd_config(.d), cron, /etc/systemd/system, /usr/local/lib/systemd/system,
  │    /etc/ld.so.preload, set-uid files in the program and world-writable dirs
  │    → (kind, id, short hash); keys by OpenSSH fingerprint, never a comment
  ├─ journalctl -o cat --cursor-file … _COMM=sshd + _COMM=sshd-session
  │    → counts; accepted logins' user, method, HMAC(salt, source) unless
  │      CONNLOG_SHARE_LOGIN_SOURCES=true; the salt is root's alone
  ├─ fail2ban-client status, cscli decisions list -o json
  └─ write <state dir>/security.json, owned like the directory
daemon thread "security" (own ApiClient), 90 s after start, then every 15 min:
  ├─ /proc/net/{tcp,tcp6,udp,udp6}: listeners on every or a public address
  ├─ apt-get -s dist-upgrade (asked again when dpkg or the lists change, or 6 h)
  │    → security updates; dpkg-query for their source package
  ├─ /proc/sys/kernel/osrelease, /boot/vmlinuz-*, /var/run/reboot-required
  ├─ security.json when younger than an hour
  └─ POST /api/agents/security (application/vnd.connlog.security.v1+json,
       bearer, X-Machine-Id), on the network inventory's schedule: when the
       report (its times aside) differs from the last one taken, at least
       daily, never twice in a minute; above 256 KiB root's items are cut
       from the end and `items_cut` says so
```

`CONNLOG_SECURITY=false` starts no thread, and `install` adds no timer.
Held to `fixtures/security-reports.json`.

## Extended metrics

Named series beyond the heartbeat's four numbers (docs/roadmap/metrics.md,
M.1 to M.5). The heartbeat, its frame and its route are unchanged.

```
run_agent_with_shutdown_inner()
  └─ after the first config: series::MetricsUploader::start   (Linux, FreeBSD)
       "metrics-upload" thread (own ApiClient)
         ├─ a first reading of the counters, so the first upload has rates
         └─ every 60 s, whatever the heartbeat interval:
              ├─ each source, panic-isolated; one that fails adds nothing
              │    net    /proc/net/dev: bytes and errors a second per
              │           interface; lo, veth*, docker*, br-*, virbr* and
              │           Proxmox's tap*, fwbr*, fwpr*, fwln* left out; the
              │           8 with the most bytes since boot. On FreeBSD
              │           (pfSense, OPNsense) the one source, from
              │           getifaddrs' AF_LINK if_data; lo0, pflog*,
              │           pfsync*, enc0 and epair* left out
              │    mounts statvfs on the mounts the disk total counts, on a
              │           DiskReader thread of their own (3 s, then the last
              │           reading); used, total, inodes in use; at most 6,
              │           / first, then the most bytes in use
              │    io     /proc/diskstats: bytes read and written a second,
              │           whole devices only; the 4 with the most sectors
              │           since boot
              │    memory /proc/meminfo: MemAvailable, swap used and total
              ├─ series::encode: catalog names only, within the bounds
              └─ POST {control}/api/agents/metrics
                   application/vnd.connlog.metrics.v1+json, bearer, X-Machine-Id
```

- **Rates come from the agent.** It sends counters' change a second, from
  the measured time between readings, so the platform never sees a reset.
  A counter that went back, or a device with no previous reading, gives no
  rate that minute.
- **Bounds, compiled in and the platform's** (`metrics-uploads.json`): 256
  series, label values of 1 to 64 bytes without control characters, values
  a Postgres `real` holds, 64 KiB. A series that does not fit is left out,
  never cut short; the platform answers 413 above them.
- **At most 61 series a host,** for the 30 MB per server-year storage
  budget: 8 interfaces of 4, 6 mounts of 3, 4 devices of 2, memory's 3.
  Each name's `max` in the catalog is the same cap, kept by the platform
  too, and `features::series` tests that the catalog adds up to no more
  than 62 (the most whose bucket rows still fit 7 to a page: 26.0 MB
  measured; 63 cost 30.0 MB).
- **Names only from the catalog** the platform shares in the same fixture,
  each with exactly its label.
- **Dropped, not queued.** A failed upload is not retried: these are
  trends, and the heartbeat already proves the host is alive. The journal
  hears once when uploads start working and once when they stop.
- **The server's toggles hold.** The loop hands the uploader
  `AgentConfig.metrics` after each config load: memory off reads and sends
  no `mem.*`, disk off no `disk.*`.
- **No new privilege.** Every source is readable by the service account.

## Network map

Opt-in on the host: nothing below runs unless the root-only
`/etc/connlog/agent.conf` sets a discovery ceiling of `peers` or above
(`CONNLOG_DISCOVERY`, written by `config set-discovery`, `config
enable-network-map` or `install --discovery` / `--enable-network-map`; an
older `CONNLOG_NETWORK_MAP=true` alone reads as `peers`), and the workspace
must turn the map on as well. The design and the guarantees given to
customers are in `apps/web/src/features/topology/README.md`; the wire formats are
`packages/agent-protocol/src/network.ts` and its fixtures.

```
run_agent_with_shutdown_inner()
  ├─ NetworkMapSettings::from_config — ceiling, site, extra ports, public probes;
  │    a level, site or port list that does not parse is warned about once and
  │    left out (a bad level falls back to CONNLOG_NETWORK_MAP, never higher)
  ├─ client.set_discovery            — X-Discovery and X-Network-Map on every heartbeat
  └─ NetworkMap::start               — flag off: no thread, nothing else below
       ├─ "network-inventory" thread (own ApiClient)
       └─ "network-probes" thread    (own ApiClient)
```

### Inventory

```
first accepted heartbeat, then every 15 min, and on response.inventory_request
  └─ network_inventory::collect()                (panic-isolated)
       ├─ getifaddrs: address + prefix; skip loopback, fe80::/10, down
       │    interfaces, container bridges by name (docker*, br-*, veth*, cni*,
       │    flannel*, cali*, vxlan*, kube-*, podman*, virbr*, lxcbr*, cilium*,
       │    weave*); real bridges (vmbr*) and VPNs (wg*, tailscale*, tun*) stay
       ├─ /proc/net/tcp, tcp6: state 0A, loopback binds dropped, one entry per
       │    port (wildcard if bound to 0.0.0.0 or :: anywhere)
       ├─ /proc/net/route: default route, lowest metric → /proc/net/arp MAC
       ├─ site and extra ports from agent.conf
       └─ sorted, at most 256 addresses and 1024 listeners
  └─ InventorySchedule: send when the SHA-256 of the body differs from the
       last accepted one (the first after a start always), at least daily, and
       on request; never twice within 60 s; a refused body (accepted: false,
       400/404/413/415/422) is not sent again until it changes or a day passes
       └─ POST {control}/api/agents/inventory
            application/vnd.connlog.inventory.v1+json, bearer, X-Machine-Id
```

### Probes

```
response.probe_request { id, targets: [{ address, ports, icmp }] }
  ├─ read leniently (ProbeRequest::from_json): a shape the agent cannot use is
  │    no request, never a failed heartbeat; cut to 32 targets × 8 ports in the
  │    order given before anything else is read; bad addresses/ports dropped
  ├─ flag off → ignored
  ├─ a request still running → this one is dropped
  └─ "network-probes" thread: reachability::run
       ├─ plan: each target's ports, then its echo; outside RFC 1918,
       │    100.64/10, 169.254/16, fc00::/7, fe80::/10 → skipped unless
       │    CONNLOG_PROBE_PUBLIC=true
       ├─ at most 4 in flight, 1 s timeout each
       ├─ TCP: connect_timeout, then close: open (rttMs) | refused | timeout
       │    | unreachable; never a byte of payload
       ├─ ICMP: unprivileged SOCK_DGRAM/IPPROTO_ICMP(V6) echo; skipped when
       │    net.ipv4.ping_group_range does not include the service's group
       └─ POST {control}/api/agents/probes
            application/vnd.connlog.probes.v1+json; a delivery failure is tried
            once more, a platform answer (accepted true or false) never
```

Safety invariants (pinned by tests in `network_map.rs`, `network_inventory.rs`,
`reachability.rs`, `simulation.rs` and `http::shared_fixtures`):

- **Off unless the host says true.** With the flag off there is no thread:
  no inventory is read or sent and no probe runs, whatever a heartbeat
  answer carries (`with_the_flag_off_nothing_is_probed_or_uploaded`).
- **The caps are compiled in.** 32 targets, 8 ports each, 4 in flight, 1 s,
  one request at a time; nothing in configuration or on the wire raises them.
- **The range guard agrees with the platform's** (`isPrivateAddress`), pinned
  by `probe-requests.json`. A public target is reported `skipped` and never
  touched unless the host sets `CONNLOG_PROBE_PUBLIC=true`.
- **No new privilege.** The ICMP echo uses the unprivileged ping socket; the
  unit gains no capability and no address family.
- **Minimal data.** Addresses with prefix length, listening port numbers, the
  gateway and its MAC, the site name and extra ports. No interface names,
  process names, users, UDP or peers; loopback-only listeners never leave
  the host.
- **A map failure never affects a heartbeat.** Both threads have their own
  HTTP client; the heartbeat loop only sends them a message, and both new
  response fields are read leniently.

## Heartbeat delivery diagnostics

`heartbeat_telemetry.rs` records a bounded, persistent, agent-owned history of
every heartbeat attempt so an operator can inspect *why* a heartbeat was
considered missed — without root, `journalctl`, or privileged journal access.
It is the data source behind `connlog-agent diagnostics heartbeats`.

```
send_heartbeat()  (http.rs, retry wrapper)
  ├─ new_request_id()                     — one opaque 128-bit id per cycle
  ├─ send_heartbeat_once(.., request_id, attempt)
  │    ├─ adds X-ConnLog-Request-Id header (auth is bearer-only; no HMAC, so
  │    │   this never touches authentication or the 32-byte frame)
  │    ├─ times the request, classifies the outcome, and records ONE event:
  │    │   accepted | http_rejected | rate_limited | server_error |
  │    │   dns_error | connection_error | connect_timeout | request_timeout |
  │    │   tls_error | serialization_error
  │    └─ logs a `component=heartbeat` line (debug on success, warn on failure)
  └─ on transient retry: records retry_scheduled; on giving up: retry_exhausted
```

Storage and bounds:

| Property        | Value                                                              |
| --------------- | ------------------------------------------------------------------ |
| Location        | `/var/lib/connlog/heartbeat-telemetry.jsonl` (systemd `StateDirectory=connlog`, `$STATE_DIRECTORY`) |
| Format          | newline-delimited JSON (one self-describing record per line)       |
| Persistence     | survives process/service restart, reboot, and the self-update swap |
| Bound           | size-based rotation, one `.1` generation kept → hard cap ≈ 2 MiB   |
| Ownership       | `0700 connlog-agent` — readable by the service account (and root), the same account ConnLog actions run as |
| Durability cost | one append per event, no `fsync` (a torn final line is skipped on read) |

Safety invariants (pinned by tests):

- **A telemetry write never affects a heartbeat.** `record()` is best-effort and
  infallible by contract; a missing/unwritable directory degrades into no-op
  writes. Verified by `telemetry_write_failure_does_not_interrupt_heartbeat`.
- **No secrets are persisted.** Detail strings are token/bearer-redacted,
  whitespace-collapsed, and length-capped; HTTP failures store only the status
  reason phrase, never the response body. Verified by the redaction tests.
- **Retries correlate.** Every attempt of one cycle shares the `request_id`.
  Verified by `telemetry_correlates_retries_under_one_request_id`.
- **Reads are crash-safe.** Corrupt/partial lines are skipped, not fatal.
  Verified by `corrupt_lines_are_skipped`.

The `diagnostics heartbeats` command is strictly read-only: no token, no
network, no service mutation, no root.

## Config persistence

There is no config file on disk for the agent config. Config comes exclusively
from the server (`GET /api/agents/config`). The persistent files are the
token, platform URL, opt-ins and BMC credentials in `/etc/connlog/agent.conf`,
local dashboard actions in `/etc/connlog/actions.toml`, the bounded heartbeat
delivery diagnostics in `/var/lib/connlog/heartbeat-telemetry.jsonl` (above),
`/var/lib/connlog/update-failed` while a rejected update is on cooldown,
`/var/lib/connlog/reboot-attempt` between handing a reboot to systemd and the
next start, and the flight recorder's `/var/lib/connlog/flight.ring`.
Uninstall removes all of them.

`AgentConfig::clamp()` is called on every config response to prevent a buggy
or malicious server from pushing values that would spin the CPU or prevent
check-ins:

| Field                     | Minimum              | Maximum        |
| ------------------------- | -------------------- | -------------- |
| `heartbeat_interval_secs` | 5 s                  | 86400 s (24 h) |
| `missed_threshold`        | 1                    | 100            |
| `max_payload_size_kb`     | 1 KB (0 = unlimited) | 1024 KB        |

---

## Wire protocol

Binary frame (v1), 32 bytes, little-endian:

| Offset | Size | Field                      |
| ------ | ---- | -------------------------- |
| 0      | 8    | uptime_seconds (u64 LE)    |
| 8      | 2    | cpu_percent × 100 (u16 LE) |
| 10     | 2    | cpu_max × 100 (u16 LE)     |
| 12     | 4    | memory_used_mb (u32 LE)    |
| 16     | 4    | memory_total_mb (u32 LE)   |
| 20     | 4    | disk_used_mb (u32 LE)      |
| 24     | 4    | disk_total_mb (u32 LE)     |
| 28     | 2    | load_1m × 100 (u16 LE)     |
| 30     | 2    | load_max × 100 (u16 LE)    |

Identity metadata travels in HTTP headers (`X-Agent-Version`, `X-Hostname`,
`X-OS`, `X-Arch`, `X-Os-Id`, `X-Os-Like`, `X-Os-Version`, `X-Os-Base-Version`, `X-Machine-Id`,
`X-Cpu-Core-Count`, etc.). There is no JSON
fallback. Every optional header's accepted values are in
`packages/agent-protocol/fixtures/heartbeat-headers.json`, which the agent
(`http::shared_fixtures`) and the platform (`@connlog/agent-protocol`) both
test against.

See `src/http.rs::encode_heartbeat` and `src/http.rs::tests` for the
byte-level encoding tests that pin this layout.

The extended metrics are a separate upload, not part of the frame: `POST
/api/agents/metrics` once a minute, `application/vnd.connlog.metrics.v1+json`
(`{"at": <unix seconds>, "series": [{"n": name, "l": {label: value}, "v":
number}]}`, `l` left out when a name has no label), with the bearer token
and `X-Machine-Id`. Its names, bounds and shapes are
`packages/agent-protocol/fixtures/metrics-uploads.json`, tested by
`features::series` here and by `@connlog/agent-protocol` (see "Extended
metrics" above).

---

## Versioning rules

Follows [Semantic Versioning 2.0.0](https://semver.org/) — see `VERSIONING.md`.

- **Patch** (x.y.Z): bug fixes, hardening, docs, tests, readability
- **Minor** (x.Y.0): backwards-compatible new features
- **Major** (X.0.0): breaking change (almost never; requires platform coordination)

Version string lives only in `Cargo.toml`. All other references use
`env!("CARGO_PKG_VERSION")` so there is a single source of truth.

The agent refuses updates to a version ≤ its current version
(`is_version_upgrade()` in `src/update/mod.rs`).

---

## Testing changes safely

```bash
# Formatting (must pass before commit)
cargo fmt --check

# Lints (no warnings allowed)
cargo clippy --all-targets -- -D warnings

# Tests (includes simulation tests that mock the platform)
cargo test

# Release build (catches linker errors and binary-size budget)
cargo build --release
```

The simulation tests in `src/simulation.rs` spin up an in-process HTTP server
and verify the full heartbeat round-trip, error handling (401, 410, 423, 500),
redirect rejection, and update-info parsing — all without touching the network.

---

## What must never be broken

In rough priority order:

1. **Auto-update chain** — an agent that cannot update is frozen forever at
   its current version. Every change that touches `src/update/` or the
   `ExecStopPost` script must preserve all updater safety invariants above.
   The one deliberate freeze is root's own (`CONNLOG_HOLD_UPDATES`): off by
   default, and never something the platform can set.
2. **Heartbeat reliability** — the agent must keep beating even when metric
   collection panics, config fetches fail, or the platform returns transient
   errors. The fallback paths (zero metrics, safe config, exponential backoff)
   are deliberate.
3. **Token safety** — the bearer token must never appear in logs. `Config`
   implements `Debug` with `[REDACTED]`. The `// SECURITY: Never log the
   token` comment in `http.rs` is not decorative.
4. **Self-uninstall safeguards** — 410 and repeated `uninstall: true` must
   trigger cleanup. The 3-heartbeat confirmation threshold prevents a single
   transient response from destroying the install. The one deliberate
   exception is root's own (`CONNLOG_MONITOR_ONLY`): off by default, never
   something the platform can set, and then only root removes the agent.
5. **Binary protocol** — the 32-byte frame layout is shared with the platform.
   Any change to field offsets or encoding must be coordinated with
   `apps/web/src/app/api/agents/heartbeat/route.ts` in the same
   commit and must bump `PROTOCOL_VERSION`.
6. **Network map consent and caps** — nothing in `network_map.rs` may run
   unless the host's own agent.conf sets a discovery ceiling of `peers` or
   above (`features::discovery`), and the
   probe caps and private-range guard in `reachability.rs` must hold whatever
   the platform sends (guarantees 1 and 3 of `apps/web/src/features/topology/README.md`). They
   are what we tell a customer's security team; a change that loosens one is
   a change to that promise.
7. **Endpoint assignment trust boundary** — `validate_assigned_endpoint` in
   `endpoint_assignment.rs` is the only thing standing between "the platform
   tells us where to heartbeat" and "an attacker tells us where to heartbeat".
   It must keep rejecting non-HTTPS, untrusted-domain, and
   localhost/private-network URLs outside debug builds. Loosening it (e.g.
   widening `TRUSTED_ENDPOINT_DOMAINS`) requires the same scrutiny as a new
   trusted root of authority.

## Quick actions (owner, 2026-10-31)

Root registers the commands the console may run (`connlog-agent action add`,
kept in the root-only `/etc/connlog/actions.toml`): an id, a label, a risk, a
time limit (at most 60 s), whether its output is shown, and the argv, run
without a shell. The console can ask for an action by its id and nothing else;
no command, argument or environment ever comes from the platform.

1. On start and whenever the file changes, the agent publishes the manifest
   (ids and labels, never the argv) to `POST /api/agents/actions/manifest`,
   an empty one when no action is left.
2. It polls `GET /api/agents/actions/pending` every few seconds while it has
   actions, and runs what it claims as its own user (`connlog-agent`), with
   a clean environment (no token, no BMC password), a fixed `PATH`, no stdin,
   the action's time limit and its output cap (at most 64 KB).
3. A shown action's output goes out as it comes: `POST
   /api/agents/actions/output` every 250 ms with what the pipes gave, never a
   UTF-8 character cut in two, `seq` to order the pieces
   (`quick-action-output.json`). A piece that fails stops the relay for that
   run; a 3 s timeout keeps a slow platform from holding the action.
4. The result (`POST /api/agents/actions/results`) carries the exit code, the
   time taken and, for a shown action, all the output. The platform relays
   output to whoever ran the action and stores none of it.

An action runs on a thread of its own (`ActionRunner` in `main.rs`), one at a
time in the order claimed, so one that takes its full time limit costs no
heartbeat. It leads its own process group: a timeout ends the group, and once
the action has exited its pipes are read for at most two more seconds, so a
process it left running cannot hold the agent.

`CONNLOG_QUICK_ACTIONS_ENABLED=false` turns every action off; with no actions
registered there is nothing to poll for.

## What may not stop the heartbeat

The loop's only job is the next heartbeat, so nothing that can block for an
unbounded time runs on its thread:

- **Quick actions** run on their own thread (above).
- **Disk totals** are read on their own thread (`DiskReader` in
  `features/metrics.rs`): a network mount whose server is gone blocks
  `statvfs`. A heartbeat waits three seconds, then sends the last numbers.
- **Checks, integrations, the network map and BMC reads** each have a thread;
  the loop only hands them work.
- **The extended metrics** upload from a thread and HTTP client of their
  own (`features/series`); the loop only hands them the metric toggles. Its
  mounts are read on a `DiskReader` thread of their own, so a dead mount
  costs the upload a moment, never the heartbeat.
- **A watchdog** catches what is left (`platform/watchdog.rs`). On a systemd
  install the agent asks systemd, in its first message, to restart it if the
  loop gives no sign of life for 20 minutes; every tick of every wait is one.
  The unit only carries `NotifyAccess=main`. There is deliberately no
  `WatchdogSec=`: armed by the unit, a watchdog would end a healthy agent
  wherever its messages do not arrive.
