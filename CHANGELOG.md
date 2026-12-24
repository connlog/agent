# Changelog

All notable changes to **connlog-agent** are recorded here.

This project follows [Semantic Versioning 2.0.0](https://semver.org/) — see
[`VERSIONING.md`](./VERSIONING.md) for the full policy. Format inspired by
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.46.4] — 2026-12-24

### Fixed

- **Turning off crash report sharing also covers a report already saved.** A
  text collected while `CONNLOG_SHARE_POSTMORTEM` was on is now deleted, not
  sent, once it is off.

## [1.46.3] — 2026-12-24

### Fixed

- **Proxmox VE's own firewall counts as a firewall.** The hardening check
  looked for a drop in the input chain itself, and Proxmox keeps its rules
  in chains that one only jumps to, so a host with its firewall on was
  reported without one, with either of Proxmox's firewall services. The
  check now follows the jumps. A host whose firewall is off, on for guests
  only, or set to let everything in still fails.
- **`sudo connlog-agent` works on RHEL and its rebuilds.** sudo there does
  not look in `/usr/local/bin`. The install and the automatic update to this
  release link the agent into `/usr/bin` on such a host. Uninstalling
  removes the link.
- **A fail2ban that runs but cannot ban is no longer called a blocker.** It
  counts its bans just the same without `nft`, or with firewalld off. The
  security report now says whether they reach a firewall (`blocks`).

## [1.46.2] — 2026-12-23

### Changed

- **The binary is 45% smaller.** 4.7 MB on x86_64 (was 8.5) and 4.1 MB on
  aarch64 (was 7.1): built for size, linked with Rust's own linker, and
  without a regex engine and a thread pool that came along unused. A
  `/pattern` in `RUST_LOG` is now matched as plain text, not as a regular
  expression.
- **It uses less memory.** The agent read every process on the host once at
  startup and kept that list while it ran, though nothing used it.

## [1.46.1] — 2026-12-19

### Fixed

- **The FreeBSD build.** The security collector imported `std::path::Path`
  at the top of the module while only its Linux half used it, and the build
  refuses unused imports, so the 1.46.0 release stopped before building
  anything. 1.46.0 was tagged but never published; 1.46.1 carries
  everything listed under it.

## [1.46.0] — Not published

### Added

- **The security report (`POST /api/agents/security`).** Every 15 minutes,
  sent when it changed and at least daily: the TCP and UDP ports listening
  on every address or a public one (never the program behind them), each
  security update apt would install with the versions it moves between and
  its source package, the running and newest installed kernel, and whether a
  reboot is asked for. All read without privilege. On by default;
  `CONNLOG_SECURITY=false` (`config set security=off`) turns it off. It is
  reporting only, so monitor only leaves it on.
- **Root's security checks (`connlog-agent-security.timer`).** Like SMART's,
  a root oneshot every 15 minutes, added by `install` only, off for good with
  `systemctl mask`. It reads sshd's effective settings, the firewall, whether
  security updates install by themselves and whether the clock is
  synchronised; fingerprints of every `authorized_keys` key and hashes of
  users, sudo members, sudoers, sshd's configuration, cron, systemd units
  under `/etc` and `/usr/local`, `/etc/ld.so.preload` and set-uid programs,
  never their content or a key's comment; SSH login counts from the journal,
  each accepted login's user and method, and its source as a keyed hash
  whose key never leaves the host (`CONNLOG_SHARE_LOGIN_SOURCES=true` sends
  the address); and whether fail2ban or CrowdSec run and how many addresses
  they ban. It writes one file the agent sends with its report. With the
  security setting off it reads and keeps nothing.

## [1.45.1] — 2026-12-19

### Fixed

- **The FreeBSD build.** The SMART collector's Linux-only constants and its
  device-list parser were compiled on FreeBSD too, unused, and the build
  refuses unused code, so the 1.45.0 release stopped before building
  anything. 1.45.0 was tagged but never published; 1.45.1 carries
  everything listed under it and 1.44.0.

## [1.45.0] — Not published

### Added

- **The heaviest processes, grouped by name (`proc.group_memory_bytes`,
  `proc.group_cpu_percent`).** Once a minute, every `/proc/<pid>/stat` the
  agent may read (all of them, unless `/proc` is mounted with `hidepid`,
  which the journal says once), added up by process name: resident memory
  as `top` counts it, and CPU over the minute as a share of the whole host.
  Ten groups: the six largest by memory, then the busiest by CPU, then by
  memory again. Only the name (`comm`) is sent, never a command line or its
  arguments. Kernel threads are left out. Within the host's budget, after
  everything else, so a typical host sends all ten and the largest none.

## [1.44.0] — Not published

### Added

- **Software RAID health (`md.array_health`).** Each md array in
  `/proc/mdstat`, read once a minute without privilege: 0 healthy, 1
  degraded (a member missing or failed, or a rebuild onto a new disk under
  way), 2 failed (inactive), on the scale of `zfs.pool_health`. A
  scheduled `check` or `resync` of a healthy array is not degraded. ZFS
  pools and md arrays share one cap of four series, the worst first, so a
  host's upload stays within its budget. Off with the server's disk toggle.
  ConnLog opens a disk array incident for either (J.11).
- **Package updates and a reboot asked for (`updates.pending`,
  `updates.security`, `system.reboot_required`).** On Debian and Ubuntu,
  `apt-get -s dist-upgrade` (a simulation from the lists the host already
  downloaded; no lock, no privilege, no network) counts the updates waiting
  and those from a security archive, and `/var/run/reboot-required` says
  whether a reboot is asked for. apt is asked again only when the package
  database or the lists change, or every six hours; each minute sends the
  last answer. A host without apt sends none of them (J.13).
- **SMART disk health (J.9, J.10).** `connlog-agent install` adds
  `connlog-agent-smart.timer`: every 30 minutes a root oneshot
  (`connlog-agent collect-smart`, no network, writes only
  `/var/lib/connlog`) saves each drive's `smartctl --json -x -n standby`
  answer to `smart.json`; the agent keeps its empty capability set and posts
  the drives from that file to `/api/agents/hardware-health` as source
  `smart`: health (a failed SMART verdict or attribute is a predicted
  failure; unreadable sectors or NVMe media errors a warning; NVMe's own
  critical warning, other than heat, failed), model, size, temperature,
  wear and sector counts; the serial number only with hostname sharing. No
  smartctl, no file, nothing sent. `systemctl mask` turns it off for good;
  an update never adds the timer, only an install does.

### Fixed

- A Docker Engine request is sent in one write (it went in pieces), and the
  series sources' commands are read while they run, so one with a long
  answer no longer waits out its deadline.

## [1.43.0] — 2026-12-17

### Added

- **An uninstall on the host tells ConnLog.** `connlog-agent uninstall` (and
  the menu's Uninstall) stops the service, then posts
  `POST /api/agents/uninstall` (`{"version":1,"source":"command"}`, with the
  token and `X-Machine-Id`) before it removes the settings, so the server
  shows as Uninstalled instead of going down and alerting. The FreeBSD
  package's pre-deinstall does the same through the hidden
  `connlog-agent notify-uninstall` (`source: "package"`) when the package is
  deleted, not when it is upgraded (`PKG_UPGRADE`). Best-effort: no token, no
  network or a refusal is printed, with what to do in the console instead,
  and the removal goes on. The console's remote uninstall sends nothing.

## [1.42.1] — 2026-12-14

### Fixed

- The build under Rust 1.100's Clippy (`chunks_exact_to_as_chunks` in the
  magic packet), which stopped the 1.42.0 release before anything was
  published. 1.42.0 was never released: this is the first agent with
  Wake-on-LAN.

## [1.42.0] — 2026-12-14

### Added

- **Wake-on-LAN.** A heartbeat answer may carry `wake_request`: up to 8
  machines, each a MAC and optionally a private address. The agent sends each
  one's magic packet (102 bytes, UDP port 9) to the directed broadcast
  address of every IPv4 subnet the host is on, three times a second apart,
  from a plain UDP socket: no raw socket, no capability. Given an address, it
  then watches for up to 5 minutes (an echo, then handshakes to 22, 80, 443,
  445, 3389) and reports `up` with the time it took, or `no-answer`, to
  `POST /api/agents/wake`. A target already handled is answered from memory,
  never woken twice. On by default (owner, 2026-12-14: Wake-on-LAN is
  switched on per machine, in its firmware); `CONNLOG_ALLOW_WAKE=false`
  (`config disable-wake`) or the monitor-only lock turns it off, reported as
  `X-Wake`. `config set wake` and the menu know it.

## [1.41.0] — 2026-12-11

### Changed

- **The metrics upload goes gzip-compressed.** The minute's extended metrics
  (`POST /api/agents/metrics`) are sent with `Content-Encoding: gzip`: a
  host's 40 series measured 2,392 bytes as JSON and 510 compressed, a fifth
  of the traffic. Every platform version accepts it (the route has gunzipped
  since it was built); other uploads are unchanged. Pure-Rust `flate2`
  (miniz_oxide), +65 KiB on the release binary.

## [1.40.0] — 2026-12-11

### Changed

- **Adding an integration makes the host a collector.** With
  `CONNLOG_COLLECTOR` unset, the agent is a collector while an integration is
  set up in `integrations.d`, weighed on every heartbeat (`X-Collector`): the
  first `integration add` turns it on and removing the last turns it off,
  with no restart. A container or the FreeBSD package no longer has to be
  started with `CONNLOG_COLLECTOR=true` before an integration is added there,
  so the console hands out one install per platform, none per device (owner,
  2026-12-11). `true` and `false` still override it; on a systemd host
  `integration add` lifts a `false`, as before, and elsewhere it says what to
  change.

## [1.39.0] — 2026-12-10

### Changed

- **The OS version goes on every heartbeat.** `X-Os-Version` no longer waits
  for `CONNLOG_EXPOSE_SYSTEM_INFO`: a version is shared by thousands of hosts
  and names none (owner, 2026-12-10). The hostname still waits for it.
- **DSM's version is its whole build.** `7.2.2-72806-3`: product version,
  build number and update, which the console writes as DSM's About page does,
  "7.2.2-72806 Update 3". 1.38.3 sent the product version alone.

### Added

- **The system under a distribution (`X-Os-Base-Version`).** For a
  distribution the agent tells by its own files, the version of the one it is
  built on: Proxmox VE's Debian (`12.7`, from `/etc/debian_version`), and
  OPNsense's and pfSense's FreeBSD (`14.1-RELEASE-p5`, from
  `freebsd-version`). The console shows "Proxmox VE 8.2.4 on Debian 12.7".

## [1.38.4] — 2026-12-10

The release of 1.38.3's changes: 1.38.3 was tagged but never published.

### Fixed

- **The release's FreeBSD jobs install their VM again.** GitHub's
  ubuntu-26.04 runner image of 2026-12-07 ships no apt index, so the FreeBSD
  VM's qemu install found no packages and the release stopped; the jobs now
  refresh the index first.

## [1.38.3] — 2026-12-10 (not published)

### Fixed

- **A Synology NAS says it runs DSM.** DSM has no os-release, so the console
  named it plain Linux; the agent now reads `/etc.defaults/VERSION` and sends
  `dsm` with its product version (`7.2.2`), and the console draws Synology's
  mark and says "Synology DSM".

## [1.38.2] — 2026-12-10

### Fixed

- **The agent reports from a host without a machine id.** Synology DSM has
  neither `/etc/machine-id` nor `/var/lib/dbus/machine-id`, so the agent
  sent no `X-Machine-Id` and the platform refused every heartbeat (400). It
  now makes an id of its own once, 128 random bits, and keeps it in the
  state directory (`machine-id`): in a container, its volume.
- **The Docker image starts on Synology DSM.** The reference `compose.yaml`
  mounted the host's root with `rslave`, which Docker refuses where `/` is a
  private mount, as on DSM ("path / is mounted on / but it is not a shared
  or slave mount"). It is now a plain read-only bind: every mount the host
  has at start is read, and one made later after a restart.
- **`integration add --kind synology` says to pass `--auth sha`.** DSM's
  SNMPv3 SHA is SHA-1, and the agent's default is SHA-256, so the documented
  command failed authentication.

## [1.38.1] — 2026-12-10

The release of 1.38.0's changes: 1.38.0 was tagged but never published.

### Fixed

- **The release builds again.** serde 1.0.229 was yanked upstream, so the
  release's `cargo deny` refused 1.38.0 and built nothing; the lockfile now
  holds 1.0.230.

## [1.38.0] — 2026-12-09 (not published)

### Added

- **Synology NAS as an integration** (`integration add --kind synology --url
  snmp://host`, W.16). A collector reads DSM's own SNMP MIB, v3 or v2c, with
  the same options as a switch: the system, power supply and fan status, the
  temperature, the model and DSM version and whether an update waits, each
  drive's health, temperature, bad sectors and remaining life, each RAID
  group's state and size, and the UPS's status, charge and load. Each part
  goes as a hardware component, as a management controller's do, so the
  platform raises an incident for a failing drive, a degraded or crashed RAID
  group, a failed fan or power supply, overheating, or a UPS on battery. The
  NAS's serial number is sent only while the workspace takes device names.
  Run in the agent's container on the NAS itself, it reads `snmp://127.0.0.1`.
- **SNMP's opaque float is read**, as Net-SNMP sends a UPS's charge and load.

### Fixed

- **`integration` works in the Docker image.** It refused anyone but root,
  and `docker compose exec` runs as the image's unprivileged user, so the
  documented way to add an integration in a container always failed. In the
  container the agent's own user, which owns the integrations' volume, may
  now run it; everywhere else it is still root's.

## [1.37.2] — 2026-12-08

### Fixed

- **An OPNsense or FreeBSD agent behind a proxy can reach ConnLog.** The rc.d
  script took only `CONNLOG_*` lines from `agent.conf`, so an `HTTPS_PROXY`
  line there never reached the agent. It now takes `HTTPS_PROXY` and
  `NO_PROXY` too, read as before, never run.
- **The on-host BMC is read directly, never through the proxy.** With
  `HTTPS_PROXY` set, the Redfish client of `CONNLOG_BMC_ENDPOINT` sent its
  requests to the proxy, which may not reach the BMC. It now connects
  directly, like a collector's integrations and the checks.

### Documentation

- **Behind an HTTPS proxy** in the README: how a server with no direct
  internet access reports through Squid or any `CONNECT` proxy, what the
  proxy must allow, and why a TLS-inspecting proxy is refused.

## [1.37.1] — 2026-12-08

### Changed

- **No change in behaviour: internal clean-up.** Every upload builds its
  request (bearer token, `X-Machine-Id`) in one place, the clock is read as
  Unix time through one module, and two unused leftovers are gone: the
  timer-driven GitHub update check (manual `--update` is unchanged) and two
  config path constants nothing read.

## [1.37.0] — 2026-12-08

### Fixed

- **Each Proxmox guest's newest backup is read with the token the agent
  makes.** A storage's content listing shows a backup only to a token that
  may allocate on the storage and back up the guest, so `PVEAuditor` got an
  empty list: every guest read "no backup found", and a failed backup run
  stayed open for its whole week. The collector now reads the logs of each
  node's last 32 `vzdump` runs (GETs, with the same token) and takes each
  guest a run finished, at the run's end, with the storage the run names.
  The listing stays as a second source for a token that can see the volumes.
  A backup read from a run whose log names no storage is sent with none.

## [1.36.1] — 2026-12-07

### Fixed

- **A failed BMC poll says why.** The log stopped at "BMC request failed", the
  same words for a refused certificate and a controller out of reach. It now
  gives the cause, and for a certificate the setting that accepts it
  (`bmc-insecure-tls=on`).
- **`config set` no longer says a restarted agent did not reach ConnLog when
  it did.** A restart moments after a heartbeat makes the next one early,
  which ConnLog answers with a 429: that is now reported as back.

## [1.36.0] — 2026-12-07

### Added

- **A BMC account that can do more than read is said where it is set up.**
  `integration add --kind redfish` and `integration test` read the
  controller's own account and role (`AccountService`, with GETs alone, as
  every other request to a BMC) and warn when the account holds any
  privilege past logging in and changing its own password, naming the role
  and what it adds, or when the controller does not show it. HPE iLO's
  per-account privileges count as well as the role's. The on-host poller
  (`CONNLOG_BMC_*`) logs the same once when it starts. The account is kept
  either way: the agent only reads, and the warning is about what a copy of
  the password could do.

## [1.35.1] — 2026-12-07

### Security

- **The release builds again.** RUSTSEC-2026-0649 was published against
  `serde_json` 1.0.154 after 1.35.0 merged: deserializing a `RawValue`
  from a `serde_json::Map` skips JSON validation. The agent never builds a
  `RawValue`, so it was not exposed, but the release's `cargo deny`
  refuses any crate with an advisory, so 1.35.0 never built. The lockfile
  now has 1.0.157 and `Cargo.toml` requires at least that; nothing else
  changes. 1.35.1 is 1.35.0's agent: everything listed under 1.35.0 and
  1.34.0 ships with it.

## [1.35.0] — 2026-12-06

### Added

- **Docker containers, opt-in** (roadmap M.8): `sudo connlog-agent config
  set docker=on` (agent.conf `CONNLOG_DOCKER`, off by default) has the
  agent read the Docker Engine at `/var/run/docker.sock` every minute, with
  `GET` alone on three paths: the container list, each named container's
  restart count and its one-shot stats. It sends `docker.containers` by
  state (running, restarting, paused, stopped) and, for up to 16 containers
  by name (restarting, then running, then the rest), whether each runs,
  its restarts since the minute before, its CPU as a percent of the host's
  and its memory less the page cache it can give back, as `docker stats`
  counts it. Never an image, a command, an environment or a log. The
  socket answers only root and the `docker` group, which can control every
  container and so is root on the host: the agent never adds itself to it.
  The administrator does (`sudo usermod -aG docker connlog-agent`, then a
  restart), and until then the journal says so once. Every Docker series
  goes only within the host's budget, ahead of the process counts. A
  minute's reading stops asking for stats after 15 seconds, for a daemon
  older than API 1.41 that ignores `one-shot`.

- **Watched units** (roadmap M.7): `sudo connlog-agent config set
  watch-units=nginx,postgresql` (agent.conf `CONNLOG_WATCH_UNITS`, at most
  8; a name without a suffix is a `.service`) has the agent ask `systemctl
  show` every minute whether each unit runs and how many times systemd
  restarted it, sent as `systemd.unit_active` and
  `systemd.unit_restarts`. A unit in a crash loop, waiting to be
  restarted, reads as not running. ConnLog opens an incident while one is
  not running, as it now does while any unit is failed. The states always
  go; the restarts only within the host's budget, ahead of the process
  counts. The setting is in the menu, `config check` and `config show`; a
  name the agent cannot watch is refused by `config set` and left out at
  startup with one warning.

- **Processes, open files and TCP connections, every minute** (roadmap
  M.6). The extended-metrics upload now carries `proc.count` (the numbered
  directories in `/proc`), `fd.allocated` (the file handles in use, from
  `/proc/sys/fs/file-nr`) and `tcp.connections` per state (`established`,
  `time_wait`, `close_wait`, IPv4 and IPv6 together, from
  `/proc/net/tcp{,6}`), all readable without privilege. They go last and
  only while the upload holds fewer than 74 series, the most a server's
  storage budget takes, so a host that already sends every interface,
  mount, device, sensor and pool leaves some or all of them out.

- **A firewall's interfaces as series, every minute** (roadmap N.13). On
  FreeBSD, so on pfSense and OPNsense, the extended-metrics uploader now
  runs with its network source alone: bytes and errors a second per
  interface, read from the link-level `if_data` that `getifaddrs` gives
  each one, under the same names as on Linux (`net.*`). Its loopback, pf's
  `pflog*` and `pfsync*`, IPsec's `enc0` and jails' `epair*` are left out;
  NICs, VLANs, laggs, bridges and VPN interfaces stay. The other sources
  stay Linux-only.

- **A switch's interfaces as series, every minute** (roadmap N.1). A
  collector reads each SNMP integration's IF-MIB counters once a minute, on
  a thread of its own beside the five-minute report, and posts one upload
  per switch to `POST /api/agents/metrics` with `integration` naming it: per
  interface (at most 64, those up or that have carried traffic first), its
  state (`if.up`) and, while it is up, bytes in and out per second, errors
  and discards per second, and its utilisation against `ifHighSpeed`. The
  rates are worked out on the collector; a switch whose `sysUpTime` went
  back restarted and sends no rate that minute, and the 32-bit octet
  counters are read only where the 64-bit ones are missing.

- **A server's management controller over Redfish, read by a collector**
  (`integration add NAME --kind redfish --url https://… --user …`): Dell
  iDRAC, HPE iLO, OpenBMC and any other controller that speaks Redfish. It
  reads which computer the controller manages (its model, whether it is on,
  and its health), the controller's own model and firmware, and the health
  of the drives, volumes, RAID controllers, fans, temperatures and power
  supplies it watches, with the same walk and the same keys as the on-host
  BMC poller. Read-only, HTTP basic authentication, the controller's
  certificate pinned like any other integration's; a document that points
  off the controller is never followed. A drive's serial number goes only
  while the workspace collects device names. One integration per
  controller.
- **The host's hardware identity, hashed.** The firmware's system UUID (in
  both byte orders) and serial number, each as a keyed SHA-256, never the
  value, so the platform can tell which server a controller manages. On
  Linux they are root's files: the unit's new `ExecStartPre=-+` step
  (`connlog-agent collect-system-id`) writes the hashes to the state
  directory, and the agent sends them (`X-System-Ids`) only on the heartbeat
  after the platform asks, which it does only while its workspace reads a
  controller over Redfish. FreeBSD sends the UUID only. A placeholder the
  firmware leaves (all zeros, "To Be Filled By O.E.M.") is no id.
- **A BMC's power readings.** Each power supply's input
  (`PowerInputWatts`, as `power_input_watts`) and, where the controller
  manages one computer, what that computer draws (the chassis's
  `PowerControl` `PowerConsumedWatts`, as the system part's
  `power_consumed_watts`), on the BMC poller and the collector alike. The
  platform keeps them, the temperatures and the fan speeds as series.
- **The agent's own panics, reported.** A panic hook keeps the newest panic
  in the state directory (`last-panic.json`, readable by the service
  account alone) and counts the ones before it, including those a
  collector caught and recovered from. On the next heartbeat that gets
  through the agent posts it to `POST /api/agents/panic`, and the platform
  sends it to its error tracking. Only what is compiled into the binary:
  where in its source it panicked, its version and thread, and the message
  only when the message is fixed text in the code; a message formatted at
  run time could hold a value from the host, and is sent as `null`. Kept
  while the platform is out of reach or busy (5xx, 429), dropped once it
  has answered.

### Changed

- A collector reads up to four integrations at once, so sixteen slow
  controllers fit in one heartbeat's report.
- `integration --help` and `integration add --help` quote
  `'connlog@pve!collector'` in their examples: unquoted, an interactive bash
  or zsh read `!collector` as a history expansion.

### Fixed

- **Running the install command again keeps the host's settings** (roadmap
  Q.20). A reinstall used to write `agent.conf` afresh with only what the
  command named, so a host lost its hostname sharing, its BMC, its
  post-mortem sharing, its collector role and any other setting made with
  `config` since. It now writes what the command makes and keeps every
  other line as it was, as it already did for remote reboot, checks and
  the network map.

## [1.34.0] — 2026-12-06

### Added

- **Monitor only: root can lock the agent so that it only reports.** `sudo
  connlog-agent config set monitor-only=on`, or `install --monitor-only`
  (`CONNLOG_MONITOR_ONLY=true` in agent.conf), and the agent refuses
  everything the dashboard could ask of the host, whatever the other
  settings say: a reboot (as if `CONNLOG_ALLOW_REMOTE_REBOOT` were off), its
  own removal (a remote uninstall is never counted, and after HTTP 410 the
  install stays and the agent asks again every five minutes), local dashboard
  actions (none is published, polled for or run), discovery (the ceiling is
  `off`) and checks. Readings, the flight recorder, signed updates and what
  root set up to be read from the host (hostname, crash reports, a BMC,
  integrations) continue. Off by default. Only root on the host lifts it or
  removes the agent (`sudo connlog-agent uninstall`); the platform cannot set
  or lift it. The root-side hook reads the same line before it removes or
  reboots anything, so a compromised agent process cannot get round it by
  writing the marker files. The agent logs which lines it is ignoring and
  reports the lock as `X-Monitor-Only`. A reinstall keeps it. The setting is
  in the menu (`sudo connlog-agent`).

## [1.33.1] — 2026-12-03

### Fixed

- **The release builds again.** `pin-project-lite` 0.2.17, which `reqwest`
  pulls in, was yanked from crates.io after 1.32.0 shipped, and the
  release's `cargo deny` refuses a yanked crate, so 1.33.0 never built.
  The lockfile now has 0.2.19; nothing else changes. 1.33.1 is 1.33.0's
  agent: everything listed under 1.33.0 ships with it.

## [1.33.0] — 2026-12-02

### Added

- **Proxmox VE: what each node and guest uses, the cluster's storage and its
  backups.** The integration now reads `cluster/resources` whole, once,
  instead of only its guests, and sends with each guest and online node its
  CPU (a share of its cores), memory, root disk and uptime, and each storage
  on each node with its type, content, whether Proxmox can reach it, and its
  use. A virtual machine's disk use is 0 unless its guest agent tells
  Proxmox; its size is always there.
- **ZFS pools of every online node** (`nodes/<node>/disks/zfs`): health, size,
  allocated and fragmentation, so a node without an agent is covered too.
- **Backups:** the guests no backup job covers
  (`cluster/backup-info/not-backed-up`), the backup runs that failed in the
  last seven days on each node (their time and guest only: Proxmox's own
  words for a failure can carry a path, and are never sent), and each
  guest's newest backup, listed from every active storage that holds
  backups, a shared one once, within 60 seconds.
- Each of these reads on its own: what the token's role cannot read, or what
  does not answer, is sent as `null`, never as an empty list, and the guests
  read all the same. `PVEAuditor` on `/`, which `integration add --local`
  and the documented steps give, reads all of it. `integration test` says
  what it could not read.

### Changed

- Guests' interfaces are read last, with their 120-second budget of their
  own, after everything above.

## [1.32.0] — 2026-12-02

### Added

- **`integration add <name> --local`: Proxmox VE set up in one command, on
  the node.** Run by root, it makes the read-only user `connlog@pve` (role
  `PVEAuditor` on `/`) if it is missing and an API token for this node
  (`connlog@pve!node-<node>`) with `pveum`, pins the certificate the node
  presents on the loopback, reads `https://127.0.0.1:8006` once and saves
  the integration. The secret goes from `pveum` straight into the
  root-and-agent-only file; it is never printed. If the first read fails,
  the token is removed again and nothing is saved. `--dry-run` prints the
  commands and runs none. The agent's service never runs `pveum`, and no
  guest, storage or network setting is touched. Users and tokens belong to
  the cluster, so each node's token carries its node's name.
- **`integration remove` takes a `--local` token away again,** and the user
  with it once no node's token is left. A token made by hand is left alone.

## [1.31.0] — 2026-12-02

### Added

- **ZFS pool health (`zfs.pool_health`).** Each imported pool's state, once
  a minute with the other series: 0 `ONLINE`, 1 `DEGRADED`, 2 anything worse
  (`FAULTED`, `UNAVAIL`, `SUSPENDED`, `REMOVED`, `OFFLINE`). Read from
  `/proc/spl/kstat/zfs/<pool>/state` (OpenZFS 0.8 and later) as the
  unprivileged service account; `zpool` is never run. At most 4 pools, the
  worst first; a host without ZFS sends nothing. Off with the server's disk
  metric. The console lists the pools on the server's Metrics tab.

## [1.30.0] — 2026-12-02

### Added

- **The agent says when its host is a Proxmox VE node (`X-Found`).** On
  every heartbeat, `proxmox=on` or `proxmox=off`, so the console can show the
  steps to add a read-only API token on a node that has none. Found by the
  presence of `/etc/pve` or `/usr/bin/pvesh`: nothing is opened, read or run,
  and no name, path or version leaves the host. It sets nothing up: reading
  Proxmox still takes `sudo connlog-agent integration add`. Not sent from the
  Docker image, which cannot see the host.

## [1.29.0] — 2026-12-02

### Added

- **`diagnostics history` names a suspension.** Two records of one boot five
  minutes or more apart, with no stop or start between them, read "Nothing
  ran on the host: suspended, a paused virtual machine, or stalled". The
  console reads the same records the same way and files the silence as
  *Suspended or frozen* instead of a network outage
  (`outage-classification.json`, four new cases). The record format is
  unchanged.

### Changed

- **`connlog-agent status` answers first, then shows systemd.** Four lines:
  the service (running for how long, restarts), the last heartbeat (accepted
  how long ago, or why it is failing: the token refused, the server disabled,
  ConnLog not reached), whether the service file is this binary's, and the
  one command to run next. systemd's own output follows as before. The
  heartbeat line needs sudo, as the record is the service account's.
- **Help is a page, not three.** The install options (remote reboot, network
  map, checks, BMC and the rest) are listed under `install --help` and
  `register --help` only. Every command still accepts them, so existing
  scripts are unaffected.
- **The agent keeps reporting when the host runs out of memory.** The service
  unit now reserves 64 MB that the kernel never reclaims from the agent
  (`MemoryMin`, cgroup v2), tells the OOM killer to take nearly anything else
  first (`OOMScoreAdjust=-900`), and caps the agent and the actions it runs at
  512 MB (`MemoryMax`), so it can never be what exhausts the host. An action
  killed at the cap does not stop the agent (`OOMPolicy=continue`). An
  installed agent gets the new unit with this update.
- **A disabled server or a refused token is no longer recorded as "ConnLog
  could not be reached".** Only a transport failure or a 5xx is; a 401, 410,
  423 or 429 is the platform answering.

### Security

- **Update files only from the platform.** The binary and signature URLs in a
  heartbeat response must be HTTPS on a trusted ConnLog domain (or one root
  added with `CONNLOG_ALLOWED_ENDPOINT_DOMAINS`), never a private or local
  address: the rule an assigned endpoint is already held to. The signature
  still decides what is installed; this decides what is fetched at all.
- **Probes and checks never go to a cloud metadata address or to the host
  itself.** `169.254.169.254`, `169.254.170.2`, `100.100.100.200`,
  `fd00:ec2::254`, loopback, multicast and broadcast are answered `skipped`
  (a check: `not-allowed`), whatever the discovery level and even with
  `CONNLOG_PROBE_PUBLIC`. An address a probe request names twice is probed
  once.
- **Every response body is read under a cap** (1 MiB; an error body 8 KiB; a
  signature 65 bytes), so nothing answering in the platform's place can make
  the agent hold an unbounded body in memory.

## [1.28.0] — 2026-12-02

### Added

- **Temperatures.** The once-a-minute metrics upload carries `temp.celsius`
  for up to six sensors read from `/sys/class/hwmon` (no privilege needed):
  each processor package, each NVMe drive and the board before single
  cores, chosen by what a sensor is and not by how hot it reads, so the same
  sensors go out every minute. A sensor is named by its chip and the chip's
  own word for it (`coretemp Package id 0`, `nvme Composite #2`). Readings
  outside -40 to 150 °C are left out.
- **Failed systemd units.** `systemd.failed_units` (how many) and
  `systemd.unit_failed` (which, at most 20, by unit name), from
  `systemctl list-units --state=failed` with a 2 second deadline. A unit that
  recovers is sent as 0 for five minutes, so the console sees it clear. A
  host without systemd sends neither, which the console shows as not
  reported. Both names were already in the platform's catalog
  (`packages/agent-protocol/fixtures/metrics-uploads.json`, with a new case);
  the console's Metrics tab draws them as they arrive.

## [1.27.0] — 2026-12-02

### Added

- **The last words carry what the machine kept of its end.** With
  `CONNLOG_SHARE_POSTMORTEM=true` (unchanged: off by default), the root step
  that collects the previous boot's last warnings after an unclean stop now
  also reads the kernel's crash record: pstore (`/sys/fs/pstore`, and
  `/var/lib/systemd/pstore` where systemd-pstore moved it), only records
  written when the flight recorder stopped, at most the 3 KB around the
  first sign of trouble. A host with a store and no record says so (`none
  saved`): the kernel did not see its own end, which points at power or a
  hard reset. A hardware watchdog that reports it reset the machine
  (`/sys/class/watchdog/*/bootstatus`) is named too. Read only: nothing in
  pstore is removed. Same redaction, same 8 KB, same
  `POST /api/agents/postmortem` (`text/plain`); the platform reads the new
  sections (`packages/agent-protocol/fixtures/last-words.json`) and shows
  older consoles' text as before. Hosts without a persistent journal now
  send last words when they have a crash record store.

## [1.26.0] — 2026-12-01

### Added

- **Root can hold the agent on its version.** `sudo connlog-agent config set
  hold-updates=on` (`CONNLOG_HOLD_UPDATES=true` in agent.conf) and the agent
  installs no release by itself: it downloads and stages nothing, and logs
  each offer as held. `sudo connlog-agent update` moves it, through the same
  signature and anti-rollback checks. Off by default. A held agent misses
  security fixes until someone updates it; the setting is for hosts whose
  owner must approve every change. The platform cannot set or lift it.

## [1.25.2] — 2026-11-29

The first release since 1.24.1: 1.24.2, 1.25.0 and 1.25.1 were never
published on their own, so this version carries every section below.

### Fixed

- **FreeBSD builds again.** The disk metrics imported two names only the
  Linux sources use, and `clippy -D warnings` refused them on FreeBSD, which
  stopped 1.25.1's release before its build.

## [1.25.1] — 2026-11-29 (tagged, never released; shipped in 1.25.2)

### Security

- **`url` 2.5.9 (RUSTSEC-2026-0592).** In 2.5.8, `Url::origin()` on a URL
  nested in thousands of `blob:` prefixes overflowed the stack. The agent
  never calls `origin()` and only parses its own platform URL and that
  platform's redirects, so it could not be reached; the release's
  `cargo deny` refuses the advisory all the same, and it stopped 1.24.2.

## [1.25.0] — 2026-11-29 (not released on its own; shipped in 1.25.1)

### Added

- **The extended metrics, once a minute.** Named series beyond the
  heartbeat's four numbers go to `POST /api/agents/metrics`
  (`application/vnd.connlog.metrics.v1+json`, docs/roadmap/metrics.md M.1)
  from a thread and HTTP client of their own, so they never hold up a
  heartbeat; the heartbeat and its 32-byte frame are unchanged. Names come
  only from the catalog the platform shares
  (`packages/agent-protocol/fixtures/metrics-uploads.json`), and every
  upload stays inside its bounds: 256 series, label values of 1 to 64 bytes,
  64 KiB. A failed upload is dropped, never queued. Linux only; no new
  privilege, no new dependency.
- **Network per interface** (M.3): bytes and errors a second, received and
  sent, from `/proc/net/dev`. `lo`, `veth*`, `docker*`, `br-*`,
  `virbr*` and Proxmox VE's per-guest `tap*`, `fwbr*`, `fwpr*` and
  `fwln*` are left out (its `vmbr*` bridges stay); a host with more than 8
  interfaces sends its 8 busiest by bytes since boot.
- **Disks per mount and per device** (M.4): used and total bytes and the
  share of inodes in use for each mount the disk total counts (at most 6:
  `/`, then those with the most bytes in use; read on their own thread so a
  dead network mount cannot stall them), and bytes read and written a
  second for each whole block device from `/proc/diskstats` (at most 4, the
  busiest since boot).
- **Available memory and swap** (M.5): `MemAvailable`, swap used and swap
  in all, from `/proc/meminfo`.
- The server's metric toggles hold for them: memory off sends no memory
  series, disk off no disk series.
- **At most 61 series a host**: 8 interfaces of 4, 6 mounts of 3, 4 devices
  of 2 and memory's 3, which the platform stores in 26.0 MB a server-year
  at 365 days, inside the 30 MB budget (roadmap metrics §4). The
  platform's catalog holds the same caps.

Before this version is released: the platform must accept the upload (it
ships with it), and the Privacy Policy's sentence naming what the upload
carries (interface names, mount paths, unit names; roadmap metrics §5.1)
must be live.

## [1.24.2] — 2026-11-29 (tagged, never released; shipped in 1.25.1)

Its release stopped at `cargo deny` on RUSTSEC-2026-0592 (see 1.25.1), and a
tag is never moved, so these fixes first ship in 1.25.1.

### Fixed

- **FreeBSD (OPNsense, pfSense): the host has a machine id.** The agent reads
  `kern.hostuuid` and sends it hashed as `X-Machine-Id`, as it does
  `/etc/machine-id` on Linux, so a token copied to another firewall is
  noticed there too. An all-zero UUID reads as none.
- **FreeBSD: `X-Boot-Id` where the kernel has `kern.boot_id`.** Never derived
  from `kern.boottime`, which moves when the clock is stepped and would
  report a reboot on every NTP correction; without it, reboots are judged by
  uptime as before.
- **The test suite passes on FreeBSD 14.** The netlink dump test and the
  systemd reboot-hook tests (which run `/bin/bash`) are Linux only; the boot
  id test expects the header exactly when the host can read one. A FreeBSD
  14.3 VM job runs clippy and the tests on every pull request that touches
  the agent.

## [1.24.1] — 2026-11-10

### Changed

- **Release only: dependencies updated.** v1.24.0 was tagged and mirrored but
  not published: the release's `cargo deny` gate failed on a new advisory,
  `pin-utils` is unmaintained (RUSTSEC-2026-0441), which came in through the
  HTTP client's dependencies. Every dependency is updated within its
  compatible range (`cargo update`, the lockfile only; no version in
  `Cargo.toml` moves), which drops `pin-utils`. 1.24.1 is the same agent
  under a new version, as a released tag is never moved: everything listed
  under 1.24.0 ships first here.

## [1.24.0] — 2026-11-10

### Added

- **A sweep's answers carry the MAC.** Each address that answered is sent
  with the MAC this host's neighbour table holds for it once the sweep is
  over (`found[].mac`, left out when there is none). The console makes it a
  device on the map at once; before, an answer waited for the next inventory
  to be paired with a MAC, up to 15 minutes later, and on a busy subnet the
  kernel had sometimes dropped the entry by then. No new data: the same
  neighbour table is already sent with the inventory from `passive` up, and
  a sweep runs only at `active`.

- **A router's networks and ARP table over SNMP.** A switch or router read
  by an SNMP integration is also asked for its own addresses with their
  masks (`ipAddrTable`) and its ARP table (`ipNetToPhysicalTable`, else
  `ipNetToMediaTable`): `switch.networks` and `switch.arp`, private IPv4
  only, left out where the device has none. The console names a lane from
  each network and draws what the ARP table holds as devices, so a VLAN that
  no server is on, behind a layer-3 switch and no firewall integration,
  shows with what is on it.

- **A sweep of a subnet this host is not on, where its root allows it.** A
  new setting, `sweep-routed` (`CONNLOG_SWEEP_ROUTED`, off by default):
  `sudo connlog-agent config set sweep-routed=on`. With it, a subnet listed
  in ConnLog to be swept from this host by name (`routed` on the request) is
  swept through its gateway when the host has no address on it: an echo and
  handshakes to the picked well-known ports, at the same rate, RFC 1918
  space only, a /22 at most. Nothing is asked over multicast there and no
  MAC is read. Without the setting the agent answers `routed-off` and sends
  nothing; a subnet outside private space is `not-private`. A subnet the
  host is on is swept as before, whatever the setting.
- **A watchdog on the loop.** On a systemd install the agent asks systemd to
  restart it if its loop stops for 20 minutes (`WATCHDOG_USEC`, sent by the
  agent; the unit gains only `NotifyAccess=main`). It is armed only where
  systemd hears the request, so an older systemd, a container or FreeBSD
  runs as before, without one.

### Fixed

- **A quick action can no longer hold the agent.** An action that left a
  process running with its output still open (a daemon it started, `cmd &`
  in a script) kept the agent waiting for that output to close, and a
  timeout did not help, because only the action itself was killed. An action
  now runs in its own process group, a timeout ends the whole group, and
  once the action has exited its output is read for at most two more
  seconds.
- **Quick actions run beside the heartbeat, not in its place.** Actions ran
  on the thread that sends heartbeats, in the sleep between two: one that
  took a minute cost a host on a 10 s plan its beats, and it read Down while
  the action ran. They now run on a thread of their own, one at a time, in
  the order they were claimed.
- **A mount that does not answer no longer stops the heartbeat.** Disk
  totals were read on the heartbeat thread, and a network mount whose server
  is gone blocks that read for minutes or for good. They are read on their
  own thread: a heartbeat waits three seconds for them, then goes out with
  the last numbers read.

## [1.23.3] — 2026-11-10

### Security

- **SNMPv3: an answer has to be as secure as the request.** A reply was
  checked for a MAC only when it said it carried one, so a reply claiming no
  security at all, with the right message id, was read as the switch's own:
  anyone on the path could write a switch's report. A Response now has to be
  authenticated (and encrypted, with a privacy password); only a Report may
  come without.
- **Checks: an IPv4 address written as IPv6 is judged as IPv4.**
  `::ffff:127.0.0.1`, `::ffff:169.254.169.254` and `::ffff:10.x.x.x` passed as
  public targets, so a check could be pointed at loopback, a metadata service
  or the LAN on a host that does not allow private targets.
- **The update step's failure note never follows a link.** Root wrote
  `/var/lib/connlog/update-failed` with a plain write in a directory the
  service account owns: a link left there was written through, as root. The
  note is now a new file or nothing, and the staged signature is read with a
  cap like the staged binary.

### Fixed

- **Sweeps stay on the wire the host is on.** A host on a /24 asked for the
  /22 around it swept the other three /24s through its gateway; a subnet
  wider than the interface's own is now refused as `not-on-subnet`.
- **A 410 is confirmed before the agent removes itself.** One 410 answer
  uninstalled at once; it now takes three in a row, 30 seconds apart, as an
  uninstall command already does.
- **A DNS check ends after 5 seconds in all.** Each datagram that was not the
  answer restarted the wait, so a resolver that kept sending them held the
  checks thread and every later request was dropped as busy.
- **Integration answers are read up to 8 MiB.** A device that kept sending a
  body was buffered whole in the agent's process.

## [1.23.2] — 2026-11-02

### Changed

- **Release only: Linux, without FreeBSD.** No release was published after
  1.21.0: v1.22.0 to v1.23.1 were tagged and mirrored, but the FreeBSD job in
  the release workflow failed every time, and every build waits on it. That
  job and the FreeBSD package build are out of the release for now; FreeBSD
  (OPNsense, pfSense) comes back as a release of its own. 1.23.2 is the same
  agent as 1.23.1 and the first release since 1.21.0: everything listed under
  1.22.0 to 1.23.1 ships first here, on Linux (x86_64, aarch64).

## [1.23.1] — 2026-11-02

### Changed

- **Release only.** v1.23.0 was tagged here and mirrored, but its release was
  never published, and a released tag is never moved. 1.23.1 is the same
  agent under a new version: everything listed under 1.23.0 ships first in
  1.23.1.

## [1.23.0] — 2026-10-30

### Added

- **What the host runs, exactly.** Every heartbeat now says the host's
  distribution and what it derives from (`X-Os-Id: rocky`, `X-Os-Like: rhel
  centos fedora`), read from os-release, and from their own files for
  OPNsense, pfSense and Proxmox VE, whose os-release says only FreeBSD or
  Debian. Its exact version (`X-Os-Version: 22.04.3`, Debian's point release
  from `debian_version`, FreeBSD's patch level) goes only while the host
  shares system info (`CONNLOG_EXPOSE_SYSTEM_INFO`), as its hostname does. In
  Docker it is the host's, through `CONNLOG_HOST_ROOT`. Read again at most
  hourly, so an upgrade without a restart still shows. The console draws the
  distribution's mark on the map, and says when a host's version is behind
  its release's latest.
- **`config set`, `get`, `show` and `check`.** One command for several
  settings, by name (`config set hostname=on discovery=passive checks=on`):
  every value checked before anything is written, one restart. A password is
  never taken on the command line; named without a value it is asked for,
  hidden, or read from stdin. `show` lists every setting with its value or
  default (the token shortened); `get` prints one; `check` reads agent.conf as
  the agent will and says what it would refuse, ignore or misread, with the
  nearest real name for a misspelt one. The console builds the `config set`
  line for what someone chooses in a server's settings drawer.
- **The menu holds every setting.** All four discovery levels, the site and
  extra ports, public probes, checks, the collector and BMC hardware health
  (the password asked for twice, never shown), staged and applied with one
  restart; a setting says what it sends before it is turned on.
- **Tab completion** for bash, zsh and fish: `connlog-agent completions
  <shell>`, and `install` puts one where each installed shell looks.
- **Quick actions are back.** Root registers commands on the host (`action
  add`, in the root-only `/etc/connlog/actions.toml`) and the console's
  Actions tab runs them by name; nothing else can be run. They were compiled
  out since 1.19. A shown action's output now goes out while it runs
  (`POST /api/agents/actions/output`, every 250 ms, within its cap), so the
  person who ran it watches it live; the platform keeps none of it. Actions
  still run as the agent's own user, with a clean environment.

### Fixed

- **A settings change cannot leave the host unwatched.** agent.conf used to be
  rewritten in place, so a full disk or a crash mid-write could lose the
  token, and a value the agent refuses at startup (`CONNLOG_CHECKS=maybe`)
  stopped it while the command said "Restarted". Now the file is written
  beside the old one and renamed over it, the agent is watched until ConnLog
  accepts a heartbeat, and if it does not come back the previous file is put
  back and the agent restarted on it, with its last log lines to say why.
- **`config` on OPNsense, pfSense and FreeBSD.** A root shell there was taken
  for a systemd install: the command wrote `/etc/connlog/agent.conf`, which the
  package never reads, and said the setting was saved. It now writes the
  package's `/usr/local/etc/connlog/agent.conf` and restarts the service.
- **`config` in Docker** prints the `-e` flags and Compose lines for the change
  instead of only refusing.
- **An action runs within seconds of the platform coming back.** While a
  heartbeat backed off after a failure (a deploy restarting the platform), the
  agent stopped asking for actions too, so a run waited out the whole backoff.
  It now keeps asking at the poll's own pace; a failing poll waits twice as
  long each time, up to 30 s, and is logged once per run of failures, not
  every 5 s.

## [1.22.1] — 2026-10-30

### Fixed

- **The release builds.** v1.22.0 was tagged here but never built: its tests
  read the wire-format fixtures they share with the platform from beside the
  crate, and this repository carries the crate alone. The fixtures now come
  with it, as `protocol-fixtures/`; `build.rs` tells the tests where they are,
  and the check limits are held to one of them (`check-limits.json`) instead of
  the platform's TypeScript source. connlog/platform refuses any file the crate
  reads from outside itself. The agent is 1.22.0's: everything listed under
  1.22.0 ships first in 1.22.1.

## [1.22.0] — 2026-10-30

### Added

- **OPNsense, pfSense and FreeBSD (T13.5).** A FreeBSD amd64 build and package
  (`connlog-agent-vX.Y.Z-freebsd-x86_64.pkg`, signed like the binaries), with an
  rc.d service that runs the agent as an unprivileged `connlog` user, or as root
  for ping. The passive level reads the firewall's ARP and NDP tables and its
  default route through the routing sysctl and VLAN tags with `SIOCGETVLAN`. A
  sweep counts what answered ARP after its handshakes, which is how it finds
  devices without ping (on Linux too); the echo falls back to a raw ICMP socket
  as root. `X-Packaging: freebsd`: never offered a self-update. The release
  workflow now runs fmt, clippy, the tests, the size budget, the signing-key
  refusal, cargo deny and a FreeBSD VM before it builds.

- **One question at install (T13.4).** `--map-network` (with `install`) and
  `config map-network` write `CONNLOG_DISCOVERY=active`: "map this network
  from here". The installer asks it once, in a terminal, when its command
  said nothing about the network, and only of an agent that has the flag.

- **A Docker image (T13.1).** `ghcr.io/connlog/agent`, published by the
  release workflow after the binaries are signed (and verified again with the
  public key alone): the static binary, its licences and nothing else, run
  unprivileged with the host's network and its root read-only at `/host`.
  `CONNLOG_PACKAGING=docker` (set by the image) turns off the self-update and
  remote reboot and makes `install`, `config` and `update` refuse;
  `CONNLOG_HOST_ROOT` reads disks and the machine id through the host's
  mount. Every heartbeat now carries `X-Packaging: systemd|docker`, so the
  console offers a Docker agent a new image, never a self-update.

- **Integrations, as a collector (Phase 10).** `CONNLOG_COLLECTOR=true` makes
  the host read the integrations in `/etc/connlog/integrations.d` and post
  what they read to `POST /api/agents/integrations` every five minutes, while
  the heartbeat answer says `integrations: true`; reported in `X-Collector`.
  Today, **Proxmox VE** through its REST API with a read-only API token
  (`PVEAuditor`): nodes, bridges, guests, each guest's interfaces (MAC,
  bridge, VLAN tag, a container's static address). `sudo connlog-agent
  integration add|list|test|remove` manages them: the secret is read from
  standard input, never the command line, each file is `root:connlog-agent`
  0640, and an integration is saved only once it reads. A self-signed node
  certificate is pinned by its SHA-256 fingerprint, checked in the TLS
  handshake, so the token is never sent anywhere else. A report names each
  integration and, when it fails, one word from a fixed list; never a
  secret, never an error's text. `rustls` is now a direct dependency for the
  pinning, the same version and provider reqwest already builds (+207 KB).

- **OPNsense as an integration (T10.2).** `integration add <name> --kind
  opnsense --url https://… --key …` reads a firewall through its REST API
  with an API key and secret (HTTP basic) of a user that only has the pages
  read: its interfaces with their IPv4 addresses and VLAN tags, its gateways
  with dpinger's state, round trip and loss, and the active DHCP leases of
  Kea, Dnsmasq or the ISC plugin, whichever answers. A lease's hostname is
  read only while the heartbeat answer says `device_names: true` (the
  workspace collects device names); otherwise no hostname leaves the host.

- **Subnet sweeps at `active` (T12.1).** A heartbeat answer's
  `sweep_request` (an IPv4 subnet, the ports, whether to ask mDNS and SSDP)
  is run only by a host at `active`, its own ceiling and the console's
  allowance both; below that it is answered `not-active` without a packet.
  Compiled-in caps: a subnet the host has an address in, a /22 at most,
  64 addresses started a second (32 in flight), an ICMP echo and TCP
  handshakes to at most 8 ports of a fixed list of 16 well-known ones, one
  `_services._dns-sd._udp.local` question (a legacy unicast query: no
  multicast group joined) and one SSDP M-SEARCH, each out of that
  interface with a TTL of 1. Results go to `POST /api/agents/sweeps`: the
  addresses that answered, their open ports, their mDNS service types and
  their SSDP `SERVER` line and types; never an mDNS instance name, never a
  UUID. One sweep at a time, on its own thread.

- **Switches and routers over SNMP (T10.3).** `integration add <name> --kind
  snmp --url snmp://host[:port]` with `--snmp-version 2c` (a community) or
  `3` (`--user`, `--auth sha256|sha`, AES-128 privacy unless
  `--no-privacy`); MD5 and DES are not offered. The agent's own SNMP
  manager (GET and GETBULK only, never a SET; engine discovery, time-window
  resync, every v3 answer authenticated) reads IF-MIB interfaces, the
  Q-BRIDGE VLANs with each port's PVID and tagged VLANs, LLDP-MIB
  neighbours and the bridge table (Q-BRIDGE, else BRIDGE-MIB). CDP, the
  device's description and its configuration are not read. `aes` and
  `cfb-mode` are new direct dependencies for RFC 3826's AES-CFB, which ring
  does not offer (pure Rust, no runtime).

- **Discovery levels.** `CONNLOG_DISCOVERY` in the root-only
  `/etc/connlog/agent.conf` sets how much this host may find out about its
  network: `off` (the default), `peers` (the network map), `passive` and
  `active` (reserved for subnet sweeps; today the same as `passive`). It is a
  ceiling: ConnLog's console chooses at or below it and cannot raise it; the
  heartbeat answer's `discovery` says what the console allows, and the host
  runs at the lower of the two (an answer without it is `peers`). Set
  with `config set-discovery <level>` or `install --discovery <level>`; a
  host with only `CONNLOG_NETWORK_MAP=true` reads as `peers`, so nothing
  installed changes level on upgrade. Reported on every heartbeat in
  `X-Discovery`, beside `X-Network-Map`.
- **VLAN ids at `passive`.** The inventory gives each address on a VLAN
  interface its 802.1Q id (`vlan`), read with one netlink link dump
  (`RTM_GETLINK`), which needs no privilege; the interface's name never
  leaves the host. A level turned down reads the inventory again at once.
- **Neighbours at `passive`.** The inventory adds the host's neighbour
  table (`neighbours`): each private entry's address, MAC and state
  (`reachable`, `stale`, `permanent`), IPv4 and IPv6, from one netlink dump
  (`RTM_GETNEIGH`) without privilege; entries without a MAC, public
  addresses and multicast MACs left out; at most 1,024, in address order.
- **The path out at `passive`.** A trace towards the default gateway and
  towards ConnLog's address (`path`), at most 16 hops, one echo per hop with
  a rising TTL over the unprivileged ping socket the probes use, the
  routers' answers read from its error queue (`IP_RECVERR`); every 6 hours
  or when the gateway changes. No trace where `net.ipv4.ping_group_range`
  does not allow the socket.

- **Observed connections, when the platform asks.** With `connections` on
  a heartbeat answer, the inventory adds the host's established TCP
  connections with private peers (`connections`): the peer, the port and
  the direction (`in` when the peer opened it to a port this host listens
  on), from `/proc/net/tcp{,6}`; never the process, the user or a byte
  count, never a public or loopback peer; at most 512. At `peers`, only the
  peers the platform named with its probe request (`peers`: the other
  opted-in hosts on the site); at `passive`, any private peer.
- **Checks for devices without an agent.** With `CONNLOG_CHECKS=true`
  (`config enable-checks`, `install --enable-checks`, a toggle in the menu),
  the agent runs the `check_request` a heartbeat answer carries and posts the
  results to `POST /api/agents/checks`
  (`application/vnd.connlog.checks.v1+json`): ping (3 echoes over the
  unprivileged ping socket), TCP connect, HTTP(S) (one GET pinned to the
  resolved address, no redirect, status, time to the first byte and the
  certificate's days left, never the body, never through a proxy) and DNS (A
  or AAAA from a given resolver). Caps compiled in: 16 checks a request, 10
  s each, each target once a minute, private targets only at `passive`,
  never loopback or multicast. Reported in `X-Checks`.

### Changed

- `config enable-network-map`, `config disable-network-map`, the menu's
  toggle and `install --enable-network-map` write `CONNLOG_DISCOVERY` with
  the `CONNLOG_NETWORK_MAP` it implies. Joining the map never lowers a
  higher level the host already allows.

## [1.21.0] — 2026-10-28

### Added

- **The network map, opt-in on each host.** With `CONNLOG_NETWORK_MAP=true`
  in the root-only `/etc/connlog/agent.conf` (`config enable-network-map`, or
  `install --enable-network-map`; off again with `config
  disable-network-map`, and a toggle in the menu), the agent:
  - sends an inventory to `POST /api/agents/inventory`
    (`application/vnd.connlog.inventory.v1+json`): interface addresses with
    prefix length (loopback, IPv6 link-local and container bridges left
    out), the TCP port numbers listening on a non-loopback address, the
    default gateway and its MAC, an optional site name
    (`CONNLOG_NETWORK_SITE`, `--network-site`) and extra ports
    (`CONNLOG_NETWORK_MAP_PORTS`, `--network-map-ports`). Read every 15
    minutes on its own thread and sent when it changed, at least daily, and
    when a heartbeat answer carries `inventory_request`;
  - runs the reachability probes a heartbeat answer's `probe_request` asks
    for, on its own thread, within compiled-in caps: 32 addresses and 8 ports
    per request, 4 in flight, 1 s each, one request at a time; a TCP
    handshake and close (never a payload) and an unprivileged ICMP echo
    (`skipped` where `ping_group_range` does not allow it). Addresses outside
    the private ranges are `skipped` unless `CONNLOG_PROBE_PUBLIC=true`.
    Results go to `POST /api/agents/probes`
    (`application/vnd.connlog.probes.v1+json`).
  A site name or port list that does not parse is refused by `install` and
  `config` and ignored, with a warning, by the running agent. A reinstall
  keeps the host's choice.
- **`X-Network-Map: enabled | disabled`** on every heartbeat.

No new crate; the systemd unit is unchanged.

## [1.20.0] — 2026-10-26

### Added

- **An interactive menu.** `sudo connlog-agent` with no arguments, in a
  terminal, opens arrow-key menus: service state and last heartbeat, on/off
  toggles for remote reboot, hostname sharing and crash reports (the same
  code as the `config` commands), check config, a test heartbeat, heartbeat
  diagnostics, and uninstall behind a typed confirmation. Without root it
  shows the status and offers to reopen with `sudo`. A bare command without
  a terminal, under systemd (`INVOCATION_ID`) or with `CONNLOG_TOKEN` set
  still runs the daemon, and every argument keeps its meaning. Adds the
  `dialoguer` crate (default features off).
- **`config disable-hostname`** turns hostname sharing off again.
- **Remote reboot is off unless the host allows it.** Only
  `CONNLOG_ALLOW_REMOTE_REBOOT=true` in the root-only `/etc/connlog/agent.conf`
  (`config enable-remote-reboot`, or `install --enable-remote-reboot`) lets the
  dashboard reboot a host. Without it, after this update, the agent refuses
  every reboot request and reports the refusal, and the root-side hook
  re-checks the same file and reboots only on an explicit true.
  `config disable-remote-reboot` and `install --disable-remote-reboot` record
  an explicit refusal. A reinstall keeps the host's existing choice unless the
  install command makes a new one. **This changes behaviour for every host
  installed before this release:** remote reboots and scheduled reboots stop
  until `sudo connlog-agent config enable-remote-reboot` is run on the host.
- **Remote reboots report their outcome.** The agent records the attempt
  before exiting for it and, on the next start, reports `completed` (new boot)
  or `failed` (same boot); refusals are reported too (`X-Reboot-State`).
- **`X-Host-Settings`** on every heartbeat: whether BMC polling, hostname
  sharing and crash reports are turned on in `agent.conf`, as on/off values
  only (`bmc=on,hostname=off,postmortem=off`). The file itself never leaves
  the host. The console shows them in a server's settings drawer.
- **`X-Boot-Id`** on every heartbeat, so the platform sees reboots exactly,
  including ones nobody requested; **`X-Remote-Reboot`** with the host setting.
- **The flight recorder.** One record a minute (CPU, memory, disk, load, OOM
  kills, pressure) in a fixed 92 KB ring at `/var/lib/connlog/flight.ring`,
  written through network outages, with start and stop records.
  `connlog-agent diagnostics history` reads it back and says what happened:
  clean, unclean or requested reboots, agent restarts, updates and kills, and
  stretches when ConnLog was unreachable.
- **The platform learns why.** When a heartbeat carries `history_request`
  after an outage, the agent sends the recorder's records for that window
  (`POST /api/agents/history`, a compact delta format: about 13 KB for a day)
  and the dashboard shows the cause: network outage, clean or requested
  reboot, crash or power loss, agent restart, update or kill.

- **Last words, opt-in.** With `CONNLOG_SHARE_POSTMORTEM=true`
  (`config enable-postmortem`), a root `ExecStartPre` step saves the previous
  boot's last journal and kernel warnings after an unclean shutdown (redacted,
  at most 8 KB), and the agent sends them with the outage report. Off by
  default.

### Fixed

- **The reboot hook never strands the agent.** When neither `systemctl reboot`
  nor the `systemd-run` fallback works, or the host refuses, the hook starts
  the agent again instead of leaving it stopped.
- **A stop is a stop.** SIGTERM/SIGINT end the loop cleanly (exit 0) instead of
  killing the process mid-request.

### Security

- **rustls 0.23.36 → 0.23.45** (RUSTSEC-2026-0285). Rustls accepted TLS 1.3
  handshake messages at the wrong encryption level when they shared a record
  with a key-changing message. The transcript stays authenticated, so this is
  not a handshake takeover, but the agent now rejects such a peer as RFC 8446
  requires.

## [1.19.0] — 2026-09-02

Security hardening release. Every item below came out of a full read-only
audit of the agent, the installer and the release pipeline.

### Security

- **Root never executes an unverified binary.** The systemd `ExecStopPost`
  hook used to copy the staged update from `/run/connlog` (writable by the
  unprivileged service account) into `/usr/local/bin` and run it as root.
  It now runs `connlog-agent apply-staged-update` from the installed binary,
  which verifies the staged file's Ed25519 signature with its own compiled-in
  key, checks that the live binary is root-owned and not group/other
  writable, runs the staged binary to confirm it reports a strictly higher
  version (a wrong-architecture or downgraded build is refused here), swaps
  it in with an atomic same-filesystem rename, and rolls back if the new
  binary cannot refresh the service. The service is started again in every
  case; a rejected update no longer leaves a host silent.
- **No signature bypass.** `force_update` from the platform used to skip
  Ed25519 verification on a build without a compiled-in key, leaving a
  server-supplied SHA-256 as the only check. The flag is now logged and
  changes nothing; a build without a key refuses every update.
- **Release builds cannot lack the key.** `build.rs` fails a release-profile
  build without a valid `CONNLOG_SIGNING_PUBLIC_KEY`, the release workflow
  checks the secret before building, CI proves the guard trips, and the
  signing script refuses to sign with a private key that does not match the
  compiled-in public key.
- **Signed downgrades and wrong-arch builds are refused** by executing the
  staged binary's `--version` before it is installed, in both the automatic
  and the manual (`connlog-agent update`) paths.
- **Redirects stay on HTTPS.** Every hop of a redirect chain during an
  artifact download must be HTTPS (five hops at most).
- **BMC requests stay on the BMC.** Redfish `@odata.id` paths from BMC
  documents are resolved against the configured endpoint and refused if they
  would leave its origin, so BMC credentials can no longer be sent to another
  host. Redfish response bodies are capped at 4 MB.
- **Local actions get a clean environment.** Action processes no longer
  inherit `CONNLOG_TOKEN` or the BMC password from the service environment.
- **Error bodies are bounded and sanitized.** Non-success response bodies are
  read to 8 KB at most, whitespace-collapsed, secret-redacted and capped
  before they are logged; config responses are capped at 1 MB.
- **A rejected token never removes the agent.** Fifty consecutive 401s used to
  self-uninstall (files deleted, no dashboard visibility). The agent now keeps
  its files, keeps retrying at the capped backoff and logs an error at
  intervals; only a 410 or a confirmed uninstall request removes anything.
- **Panic isolation is real again.** The release profile no longer sets
  `panic = "abort"`, which had made the `catch_unwind` around metric
  collection a no-op.
- **Dependency advisories fixed**: `rustls-webpki` (RUSTSEC-2026-0049,
  -0098, -0099), `crossbeam-epoch` (RUSTSEC-2026-0204), `anyhow`
  (RUSTSEC-2026-0190). `cargo deny` now runs in CI; GitHub Actions are pinned
  to commit SHAs; release signing uses OpenSSL only (no `pip install` in the
  job that holds the private key); releases carry build provenance
  attestations.
- **Install hygiene.** The installed binary is written 0755 root:root and the
  update and refresh paths refuse anything else; helper commands run with a
  fixed `PATH`; the token must be `agent_` plus 64 hex characters and no
  EnvironmentFile value may contain a control character (a newline in a token
  could otherwise add lines to `/etc/connlog/agent.conf`).
- **Drive serial numbers follow the hostname opt-in.** BMC hardware reports
  include `serial_number` only when `CONNLOG_EXPOSE_SYSTEM_INFO=true`.
- **Nothing is published for a feature that is off.** The quick-actions
  manifest is no longer sent to the platform while remote control is
  compiled out.

### Changed

- **Uninstall removes everything.** `connlog-agent uninstall` and the remote
  uninstall now also remove `/var/lib/connlog` and any update leftovers.
- **Token via the environment.** Documentation, `--help` and the installer
  use `CONNLOG_TOKEN=... connlog-agent install`; `--token` still works but
  is visible to every user on the host through `/proc`.
- **The installer lives in the platform repository** (`public/install.sh`,
  served at `https://connlog.com/install.sh`). It is POSIX `sh`, fails closed
  on every check, verifies the release signature with the pinned public key,
  installs root-owned, and no longer falls back to `v0.1.0`. The stale copy
  in this repository is gone.
- New `/var/lib/connlog/update-failed` note: after a rejected update the
  agent does not download the same version again for a day.

### Added

- **Logical CPU count in heartbeats.** The agent now sends an
  `X-Cpu-Core-Count` header alongside each heartbeat (from `/proc/stat` on
  Linux, `sysinfo` elsewhere), so the dashboard can read the load average
  against the size of the machine instead of a fixed scale. Hardware
  identity, not a metric: it is sent regardless of the CPU metric toggle and
  is not affected by hostname sharing. The 32-byte frame is unchanged; an
  older platform ignores the header.

## [1.18.0] — 2026-08-18

### Added

- **`connlog-agent config enable-hostname`.** Creates `/etc/connlog/agent.conf`
  if it is missing, sets `CONNLOG_EXPOSE_SYSTEM_INFO=true` without touching the
  token or other keys, and restarts the systemd service so hostname sharing
  takes effect. `install --expose-system-info` now persists the same flag into
  the file.

## [1.17.1] — 2026-08-12

### Fixed

- **Remote reboot no longer deadlocks in ExecStopPost.** `systemctl reboot`
  without `--no-block` waits for every unit (including `connlog-agent`) to
  finish deactivating, but the reboot command itself was still inside
  `ExecStopPost` — so the host never rebooted after the three heartbeat
  confirmations. Reboot is now `systemctl reboot --no-block`, with a
  `systemd-run` fallback.

## [1.17.0] — 2026-08-12

### Added

- **Remote host reboot from the ConnLog dashboard.** When the platform sets
  `reboot: true` on three consecutive heartbeat responses, the agent writes
  `/run/connlog/.reboot_requested` and exits cleanly so the systemd
  `ExecStopPost` hook (root via `+`) runs `systemctl reboot`. The agent
  refuses to exit if the installed unit file does not yet include the reboot
  branch (avoids leaving the service permanently stopped under
  `Restart=on-failure`). Updating to this release refreshes the unit via the
  existing self-update `refresh-service` path.

### Fixed

- **Heartbeat load encoding no longer wraps extreme values.** Load averages
  above 655.34 are clamped to 65534 in the 32-byte frame so they cannot wrap
  to a small plausible-looking u16 (e.g. load 700 previously became ~44.64).

## [1.16.0] — 2026-07-25

### Fixed

- **BMC hardware health now works beyond Dell/HPE RAID.** The Redfish poller
  skipped an entire system when it exposed no `Storage` subsystem, so OpenBMC,
  no-RAID hosts, and older HPE iLO4 reported nothing. Storage is now optional:
  the poller always captures overall system health and continues to the rest of
  the tree.

### Added

- **First-class BMC configuration.** `--bmc-endpoint`, `--bmc-username`,
  `--bmc-password`, `--bmc-poll-interval` and `--bmc-insecure-tls` are now real
  CLI flags (shown in `--help`), each backed by its `CONNLOG_BMC_*` env var, so
  BMC settings compose CLI > env / `agent.conf` > default just like the token.
  `connlog-agent install --bmc-endpoint … --bmc-username … --bmc-password …`
  now persists them into `/etc/connlog/agent.conf` (0600, shell-escaped) so the
  installed systemd service polls the BMC. The password is redacted in any
  rendered `Config` (new security test) and never logged or forwarded.
- **Broader Redfish coverage (Dell iDRAC / HPE iLO / OpenBMC).** In addition to
  drives, RAID volumes and storage controllers, the poller now reports overall
  `ComputerSystem` health (with CPU/RAM summary roll-ups), chassis **fans**,
  health-tracked **temperature** sensors, and **power supplies** — the signals
  operators actually alert on. New `component_type`s (`system`, `fan`,
  `temperature`, `psu`) flow through the existing platform ingest unchanged
  (the platform's `component_type` is free-form). Temperature sensors without a
  BMC-reported health status are skipped so the report stays signal, not noise.

## [1.15.1] — 2026-07-12

### Changed

- **Module reorganization — no behavior change.** The crate root previously
  mixed the essential daemon loop (config, identity, transport, wire
  protocol, endpoint assignment) with bolt-on capabilities and the
  self-update subsystem as flat files. `metrics.rs`, `quick_actions.rs`,
  `action_cli.rs`, `heartbeat_telemetry.rs`, and `bmc.rs` now live under
  `src/features/` (each degrades independently without affecting heartbeat
  delivery); `update.rs` becomes `src/update/mod.rs`, isolated on its own
  since it is the single highest-blast-radius code path in the agent. Pure
  file moves and import-path updates — no logic changed in any file. See
  `docs/agent-architecture.md` for the updated source map.

## [1.15.0] — 2026-07-11

### Added

- **BMC hardware health monitoring (iDRAC / iLO via Redfish).** The agent can
  now poll the machine's out-of-band management controller and report storage
  hardware health — physical drives (including SMART failure prediction and
  media life), RAID volumes, and storage controllers — to the platform, which
  alerts on transitions such as a drive going CRITICAL or predicting failure.
  Opt-in and fully isolated from the heartbeat loop: enable it by setting
  `CONNLOG_BMC_ENDPOINT`, `CONNLOG_BMC_USERNAME`, and `CONNLOG_BMC_PASSWORD`
  in `/etc/connlog/agent.conf`. Optional: `CONNLOG_BMC_POLL_INTERVAL_SECS`
  (default 300, clamped 60–3600) and `CONNLOG_BMC_INSECURE_TLS=true` to accept
  the BMC's self-signed certificate. BMC credentials are sent only to the BMC
  itself, never logged, and never forwarded to the platform. Requires a
  platform running the `/api/agents/hardware-health` endpoint.

## [1.14.1] — 2026-07-11

### Fixed

- **False offline flaps after a single bad heartbeat cycle.** Three delivery
  behaviors could each keep the platform's `lastHeartbeatAt` stale past the
  offline threshold (`interval × missedThreshold`) after one hiccup, flapping
  the agent OFFLINE→ONLINE within seconds and sending a false AGENT_DOWN
  alert. Agents on the shortest interval (10s × 3 = a 30s budget) were hit
  hardest. (The platform's threshold also gained one interval of slack in a
  companion change.)
  - **429/5xx classification.** HTTP 429 and non-gateway 5xx responses were
    treated as non-transient and hit the 30s exponential backoff — a single
    platform 500 blew a 10s-interval agent's entire offline budget. All 5xx
    are now transient (backoff stays near the heartbeat interval), and 429
    maps to a dedicated `RateLimited` error that honors `Retry-After`
    (floored at one interval, capped at 1 hour) and is never retried
    in-cycle.
  - **In-cycle retry budget.** One heartbeat cycle could hold
    `lastHeartbeatAt` stale for ~31s (three attempts × 10s request timeout
    plus retry delays). A cycle now carries a wall-clock budget equal to the
    heartbeat interval: retries that do not fit are skipped, and each
    attempt's request timeout shrinks to the remaining budget.
  - **Fixed-cadence scheduling.** The next heartbeat was slept a full
    jittered interval after the previous cycle *completed*, so request time
    and post-heartbeat work stretched every wire gap past the interval. The
    next heartbeat now fires one jittered interval after the cycle *started*,
    floored at 0.9 × interval so a slow cycle can never compress the wire gap
    below the platform's minimum-interval grace. Heartbeat jitter is now
    positive-only (+0..10% instead of ±10%) for the same reason.

- **Copyright holder corrected.** The MIT `LICENSE` and the README previously
  named an unrelated entity as the copyright holder. There is no record establishing that entity as the owner of ConnLog or
  this code, so it has been replaced with the project's canonical identity,
  `ConnLog`, matching the ConnLog platform's published legal identity. The
  registered legal entity name is still pending configuration on the platform
  (`NEXT_PUBLIC_LEGAL_BUSINESS_NAME`); once set it should be reflected here as
  `Copyright (c) 2026 <Legal Entity>, trading as ConnLog`.

## [1.14.0] — 2026-06-23

### Added

- **Heartbeat delivery diagnostics.** A new `connlog-agent diagnostics
  heartbeats` command shows exactly what the agent believes happened to recent
  heartbeat attempts — retries, response codes, and transport failures —
  without root, `journalctl`, or any privileged journal access. It is safe to
  run through a ConnLog remote action without `sudo`: it reads only local
  state, never contacts the platform, never sends a heartbeat, never mutates
  service state, and never prints secrets, signatures, credentials, or raw
  heartbeat payloads.
  - Flags: `--since <24h|72h|30m|7d|…>` (default `24h`), `--limit <N>` (default
    `100`), `--format text|json` (default `text`). The text format opens with a
    summary (records inspected, cycles, accepted/failed/retried, last
    accepted/last failure, grouped failure categories) followed by a
    chronological event list; the JSON format is a stable, schema-versioned
    document (`schema_version`, `generated_at_utc`, period, limit, summary
    counts, and event records). The command clearly distinguishes "no telemetry
    available yet" from "all heartbeats succeeded".
- **Bounded, persistent heartbeat telemetry store.** The agent now records a
  per-attempt lifecycle history of every heartbeat to
  `/var/lib/connlog/heartbeat-telemetry.jsonl` (newline-delimited JSON). It
  survives process restart, service restart, reboot, and the self-update binary
  swap, and is bounded by size-based rotation (one rotated generation; total
  on-disk usage hard-capped at ~2 MiB). Captured per record: UTC timestamp,
  correlation id, attempt number, lifecycle event type, outcome, HTTP status,
  duration, retry delay, endpoint host, error category, and a sanitized detail.
  Telemetry writes are best-effort and fully isolated — a write failure can
  never block, delay, or fail a heartbeat, and corrupt/partial records are
  skipped on read.
- **Stable heartbeat correlation id.** Each heartbeat cycle is assigned an
  opaque 128-bit id that ties all of its retries together in the local
  diagnostics store and in structured logs, and is also sent as an
  `X-ConnLog-Request-Id` HTTP header. Heartbeat authentication is bearer-token
  only (there is no per-request HMAC over headers or body), and the platform
  ignores unknown headers, so this header is fully backwards-compatible and
  does **not** alter authentication semantics, invalidate any signature, or
  change the 32-byte binary frame.
- **Structured heartbeat lifecycle logs.** Each delivery outcome is logged as a
  grep-friendly `component=heartbeat` line carrying `hb_id`, `attempt`,
  `outcome`, `error_category`, `status_code`, `duration_ms`, and
  `retry_delay_ms`. Successful heartbeats log at `debug` (low-noise); failures,
  retries, and retry exhaustion log at `warn` so they are visible at the
  default level.

### Changed

- The installed systemd unit now declares `StateDirectory=connlog`
  (`StateDirectoryMode=0700`), so systemd provisions `/var/lib/connlog` owned by
  the unprivileged `connlog-agent` service account. Existing installs pick this
  up automatically on the next self-update (the update hook refreshes the
  service file from the new binary before restarting). `ProtectSystem=strict`
  and every other hardening flag are unchanged, and the directory is readable
  only by the service account (and root) — the same account ConnLog actions run
  as, so the diagnostics command works without `sudo`.

### Security

- The diagnostics command and the on-disk store never expose HMAC signatures,
  agent secrets, authorization headers, raw request bodies, full URLs with
  tokens/query parameters, cookies, environment secrets, or raw backend
  response bodies. All persisted/displayed error detail is redacted (agent
  tokens, bearer credentials, and common secret query params), whitespace-
  collapsed, and length-capped. HTTP failures store only the status reason
  phrase, never the response body. No new privileges, groups, or journal access
  are required, and `no_new_privileges` in the action sandbox is unaffected.

## [1.13.0] — 2026-06-12

### Fixed

- Heartbeats now retry transient gateway errors (HTTP 502/503/504) up to three
  times with short backoff before surfacing a failure, so brief platform deploy
  blips do not immediately push agents into a long retry window.
- Transient heartbeat failures back off at the configured heartbeat interval
  (capped at 120s) instead of jumping straight to a 30s minimum, keeping agents
  inside the platform's missed-heartbeat threshold on fast intervals.
- Update artifact downloads (binary, signature, checksum) use the same
  transient retry policy. SHA-256 / Ed25519 verification and the staging /
  `ExecStopPost` swap path are unchanged.

## [1.12.0] — 2026-06-10

### Changed

- The agent now always sends `X-OS`/`X-Arch` headers with every heartbeat,
  regardless of the `CONNLOG_EXPOSE_SYSTEM_INFO` opt-in. These are generic
  platform descriptors (e.g. "linux"/"x86_64") needed so the platform can
  select the correct self-update binary; they are not machine-identifying.
  `CONNLOG_EXPOSE_SYSTEM_INFO` now governs `X-Hostname` only — the platform
  does not persist or display OS/architecture unless hostname sharing is
  also enabled. Previously, agents that had not opted in to
  `CONNLOG_EXPOSE_SYSTEM_INFO` could never receive auto-updates because the
  platform had no way to pick a matching binary.

## [1.11.0] — 2026-06-07

### Added

- Agents now ask the platform which heartbeat endpoint to use via
  `GET /api/agents/endpoint-assignment` (V1 endpoint assignment). On startup,
  every ~24h thereafter, and immediately after 3 consecutive transport-level
  heartbeat failures, the agent fetches an assignment, validates it against a
  trusted-domain allowlist (HTTPS, `connlog.com`/subdomains or
  `CONNLOG_ALLOWED_ENDPOINT_DOMAINS`, no localhost/private networks outside
  debug builds), and — only if it passes — repoints heartbeats at it.
  Anything that fails validation is discarded and the agent falls back to its
  default platform heartbeat URL. This lays the groundwork for migrating to
  regional heartbeat servers (e.g. `https://eu-1.connlog.com`) with **zero**
  further agent changes. Fully backwards compatible: with no regions
  configured on the platform (the only state today), every agent behaves
  exactly as before. See `docs/agent-architecture.md` → "Endpoint assignment
  flow (V1)".

## [1.10.0] — 2026-06-02

### Added

- Hostname, OS type, and architecture are now **opt-in only**. By default these
  fields are not transmitted to ConnLog (privacy-preserving default, GDPR
  alignment). To share system identity, add
  `CONNLOG_EXPOSE_SYSTEM_INFO=true` to `/etc/connlog/agent.conf` and restart
  the agent service. This is intentionally an explicit operator choice; the
  platform will clear any previously stored values on the next heartbeat from
  an agent that does not send the headers.

## [1.9.0] — 2026-06-01

### Removed

- Removed the extended metrics feature (disk resource discovery, network
  interface discovery, inode metrics, per-interface traffic sampling).
  The agent no longer collects or transmits resource discovery payloads or
  metric samples to `/api/agents/resources/discovery` or
  `/api/agents/resources/samples`. Basic CPU, memory, disk usage, and load
  metrics via the standard heartbeat are unaffected.
- Removed `ExtendedMetricsConfig` from `AgentConfig` (was opt-in via the
  `extendedMetrics` heartbeat response field with `#[serde(default)]`).

## [1.8.5] — 2026-05-10

### Added

- Added a lightweight quick-action command poll while the agent is waiting for
  the next heartbeat. Agents now check `/api/agents/actions/pending` every
  5 seconds by default during the heartbeat sleep window so dashboard-requested commands
  start much faster without increasing the full metric heartbeat rate.
- Added `connlog-agent refresh-service [--restart]` and
  `connlog-agent diagnostics service` so operators can refresh or inspect the
  installed systemd unit without reinstalling the agent.

### Fixed

- Kept the existing heartbeat-delivered quick-action path intact and covered
  the new poll endpoint with a simulation test so pending requests are still
  claimed and executed by ID only.
- Self-update now refreshes the installed systemd service from the new binary
  before restarting. If refresh fails, the update hook logs loudly, rolls the
  binary back, and leaves the service stopped instead of silently running a new
  binary under a stale unit file.

## [1.8.3] — 2026-05-09

### Fixed

- Removed the systemd `SystemCallFilter` sandbox from the agent service because
  it caused locally registered Quick Actions to fail with `Bad system call`
  when running common host diagnostic tools such as `ip a`, `ip route`, `ss`,
  `df`, `docker ps`, and `systemctl status`.

### Security

- Kept the rest of the service hardening intact: the agent still runs as the
  unprivileged `connlog-agent` user with `NoNewPrivileges`, strict filesystem
  protection, empty capabilities, namespace restrictions, and restricted address
  families.
- Kept `AF_NETLINK` allowed in `RestrictAddressFamilies` so network inspection
  tools can query interface and route information without removing the broader
  sandbox.

## [1.8.2] — 2026-05-09

### Fixed

- Allowed `AF_NETLINK` in the systemd service sandbox so locally registered
  Quick Actions can run read-only network inspection tools such as `ip a`,
  `ip route`, and `ss`. The previous sandbox only allowed `AF_INET`,
  `AF_INET6`, and `AF_UNIX`, causing `iproute2` commands to fail with
  `Bad system call` when executed from the unprivileged `connlog-agent`
  service.

### Security

- Kept the existing systemd hardening intact and added only the minimal address
  family required for network diagnostics. Privileged syscalls, reboot, mount,
  raw I/O, module loading, and other denied syscall groups remain blocked.

## [1.8.1] — 2026-05-09

### Fixed

- `/etc/connlog` is now installed as `0750 root:connlog-agent` (was `0700
  root:root`), and `actions.toml` is written as `0640`. The unprivileged
  service user (`connlog-agent`) could not traverse the directory, so it
  silently published an empty action list on every heartbeat — newly registered
  local actions never appeared in the dashboard. Running as root (e.g.
  `connlog-agent action add`) also auto-repairs the permissions on load so
  existing installs are fixed without a reinstall.

## [1.8.0] — 2026-05-09

### Added

- Added `connlog-agent action add`, a beginner-friendly interactive flow for
  registering local dashboard actions with a label, description, command,
  output preference, and confirmation preference.
- Added `connlog-agent action list`, `action remove`, `action enable`,
  `action disable`, and `action test`, while keeping the plural `actions`
  command working as an alias.
- Added simple shell-like command-line parsing for interactive action setup so
  commands such as `df -h` and `systemctl status nginx` are stored as argv
  arrays without running through a shell.
- Added risky-command detection for common state-changing commands, defaulting
  dashboard confirmation to required when a command looks risky.

### Changed

- Simplified root `--help` around common install/status/action workflows and
  moved detailed action usage into `connlog-agent action --help`.
- Added a `diagnostics` command group for config and heartbeat checks while
  keeping the previous top-level diagnostic commands and legacy flags working.
- Default simple actions now use category `Custom`, risk `medium`, a 15-second
  timeout, and bounded ephemeral output when users choose to show output.

### Security

- Preserved the existing local action security contract: ConnLog receives only
  action metadata and IDs, raw command argv remains local on the agent host, and
  dashboard requests still validate action IDs locally before execution.

## [1.7.0] — 2026-05-09

### Added

- Added `connlog-agent actions register` so operators can register a local
  action from the agent CLI and have it appear in the dashboard after the next
  heartbeat.
- Added `connlog-agent actions list` and `connlog-agent actions remove` for
  inspecting and removing local action definitions.

### Changed

- The local action config file remains the source of truth, but operators
  no longer need to hand-edit it for the common add/list/remove workflow.

## [1.6.1] — 2026-05-09

### Changed

- Modernized the CLI help around first-run setup:
  - Added first-class `register`, `install`, `uninstall`, `status`,
    `update`, `check-config`, and `test-heartbeat` subcommands.
  - Kept legacy flags such as `--install`, `--status`, `--check-config`,
    and `--test-heartbeat` working for existing scripts.
  - Clarified that `register` runs in the foreground and `install` is the
    normal systemd service path for servers.

## [1.6.0] — 2026-05-09

### Added

- Added locally registered quick actions. The platform can request registered
  action IDs, and the agent remains the authority for what executable argv may
  run.
- Added per-action output controls for hidden vs ephemeral output, bounded
  stdout/stderr capture, timeout enforcement, and a local quick-actions kill
  switch.

### Security

- Quick actions execute without `sh -c`, receive no dashboard-provided stdin or
  arguments, and refuse unknown or disabled action IDs.

## [1.5.1] — 2026-05-08

### Fixed

- Remote uninstall now reliably cleans up all agent files. Previously, if
  `INVOCATION_ID` was not set, the agent fell back to an in-process uninstall
  that always failed because the runtime process is never root. The fix writes
  the `/run/connlog/.uninstall_requested` marker unconditionally and exits;
  the systemd `ExecStopPost=+` hook (runs as root) performs the actual
  cleanup. If the marker write fails, a clear manual-cleanup instruction is
  logged instead of a misleading "requires sudo" error.

## [1.5.0] — 2026-05-08

### Added

- Added interval-based Linux CPU measurement from `/proc/stat` counters.
- Added peak-core CPU reporting in the existing heartbeat frame's `cpu_max`
  field.

### Changed

- The first CPU sample is now reported as unavailable until a real interval
  delta exists, instead of sending a misleading fake zero.
- Heartbeat JSON keeps the public metrics field set stable while omitting CPU
  only when the first interval is still collecting.

## [1.4.1] — 2026-05-07

### Changed

- Renamed public GitHub repository usage from `connlog/connlog-agent` to
  `connlog/agent` in the updater metadata path (`src/update.rs`) and package
  metadata (`Cargo.toml`).
- Kept installed runtime identity stable: binary name (`connlog-agent`),
  systemd service (`connlog-agent`), install path
  (`/usr/local/bin/connlog-agent`), config/state paths, release artifact
  naming, and signature/checksum verification behavior are unchanged.
- Added repository-rename compatibility note at `docs/REPO_RENAME.md` to
  document redirect expectations for older installed agents.

## [1.4.0] — 2026-05-07

### Added

- **Opt-in extended Linux metrics: disk mount and network interface monitoring.**
  Agents on paid plans (Developer+) can be enabled for extended metrics via the
  dashboard. When enabled, the agent discovers disk mounts and network interfaces
  on the host and reports them to the platform. Only Linux is supported.
  - `ExtendedMetricsConfig` in agent config controls whether extended metrics
    are enabled, which disk/network keys to sample, and whether discovery should
    be re-run.
  - New `extended_metrics.rs` module: discovers disk mounts from
    `/proc/self/mountinfo` + `statvfs()`, and network interfaces from
    `/proc/net/dev`. Virtual/container filesystems and loopback/virtual network
    interfaces are automatically excluded from default monitoring.
  - Disk samples include: used/available/total MB, usage %, inode usage %.
  - Network samples include: rx/tx bytes/second (rate-calculated), rx/tx
    errors delta, rx/tx dropped delta. Counter resets (interface restart or
    overflow) are detected and skipped to avoid false spikes.
  - Discovery is sent to `POST /api/agents/resources/discovery`; samples to
    `POST /api/agents/resources/samples`. Both are separate lightweight JSON
    calls — the 32-byte binary heartbeat is unchanged.
- `src/extended_metrics.rs` — new module with `ExtendedMetricsState`,
  `collect_discovery()`, and `collect_samples()`.

### Changed

- Heartbeat config response now carries `extendedMetrics` block:
  `enabled`, `discoverResources`, `collectDisks`, `collectNetwork`,
  `monitoredDiskKeys`, `monitoredNetworkKeys`.
- Main loop now conditionally runs the discovery + sample collection cycle
  in parallel with the heartbeat when `extendedMetrics.enabled` is true.
- Discovery is only sent when `discoverResources` flag is set by the platform
  (cleared after first successful ingestion).
- Removed Windows support. Windows-specific files (`WINDOWS.md`,
  `src/install/windows.rs`, `src/platform/windows.rs`, `src/service/windows.rs`)
  have been removed. The agent is Linux-first and the Windows path was untested
  and incomplete.

## [1.3.8] — 2026-05-07

### Security

- **ExecStopPost binary replacement is now atomic.** The previous
  `cp /run/connlog/connlog-agent-new /usr/local/bin/connlog-agent` wrote
  directly to the live binary path. A power failure or OOM-kill during
  the copy would leave a partially-written, corrupt binary — bricking the
  agent permanently. Fixed by staging to
  `/usr/local/bin/connlog-agent.new` first, setting permissions, then
  using `mv` (an atomic `rename()` within the same filesystem). The live
  binary is never touched until the replacement is fully written to disk.
- **Service-file refresh in ExecStopPost is now atomic.** The previous
  implementation wrote the new `.service` file to `/run/connlog/` (tmpfs)
  and then `mv`-ed it to `/etc/systemd/system/`. A cross-filesystem `mv`
  is not atomic (kernel falls back to copy + unlink). Fixed by writing
  the temp file directly to `/etc/systemd/system/connlog-agent.service.new`
  then using `mv` within the same filesystem.

### Added

- `docs/agent-architecture.md` — architecture reference for contributors,
  auditors, and security researchers. Covers startup, heartbeat, update,
  install/uninstall flows, updater safety invariants, wire protocol layout,
  versioning rules, and what must never be broken.
- `LICENSE` — MIT license file. (Copyright holder corrected under Unreleased.)
- Tests for `require_https` in `update.rs`: verifies that HTTP, FTP, and
  empty URLs are rejected by the update download path.
- Tests for `verify_sha256` in `update.rs`: verifies correct hash is
  accepted, wrong hash is rejected with a named error, and the comparison
  is case-insensitive (platform may return uppercase hex).
- Tests for ExecStopPost atomicity in `install/linux.rs`: pins the
  `.new` staging + `mv` pattern and the same-filesystem service file temp
  location so they cannot be silently reverted.

### Changed

- `README.md` License section now links to the `LICENSE` file and names
  the copyright holder.

## [1.3.7] — 2026-05-04

### Fixed

- **CPU usage no longer stuck at 0%.** `MetricsCollector::new()` was using
  `System::new()`, which creates an *empty* sysinfo system with no CPUs
  enumerated. `refresh_cpu_usage()` only refreshes CPUs already in the
  list, so the list stayed empty forever and `global_cpu_usage()` always
  returned `0.0`. Switched to `System::new_all()` for the initial
  enumeration; subsequent ticks still use the cheap `refresh_cpu_usage()`
  + sleep + `refresh_cpu_usage()` recipe.
- **1-minute load average reads `/proc/loadavg` directly on Linux.** The
  sysinfo wrapper has been observed to silently return `0.00` on some
  hosts. Reading the file directly is a single `read_to_string` of a
  ~30-byte file with a stable, well-defined format — no extra deps and no
  surprise-zeros. Falls back to `sysinfo::System::load_average()` on
  non-Linux.

## [1.3.6] — 2026-05-04

### Fixed

- **Systemd sandbox no longer blocks `/proc` reads.** The unit shipped
  `ProtectProc=invisible` and `ProcSubset=pid`, which together hide almost
  all of `/proc` from the service. `sysinfo` reads `/proc/meminfo`,
  `/proc/stat`, `/proc/loadavg`, `/proc/uptime`, and `/proc/diskstats` to
  produce metrics; with those two flags set, every read returned ENOENT and
  the agent silently sent zeros for CPU, memory, disk, load, *and uptime*.
  The dashboard cards then displayed `0%` / `0 MB` even though heartbeats
  were arriving normally. Removed both directives. The remaining hardening
  (NoNewPrivileges, ProtectSystem=strict, ProtectHome, syscall filter,
  RestrictAddressFamilies, capability drop, namespace and realtime
  restrictions, MemoryDenyWriteExecute, etc.) is unchanged. Added a
  regression test that fails if either flag is reintroduced.

## [1.3.5] — 2026-05-04

### Added

- **Per-heartbeat diagnostic line.** Every heartbeat now logs a single
  `info!` line containing the agent version, fetched config (version +
  metric toggles), the raw values sysinfo returned, and the values
  actually placed on the wire. This is the fastest way to diagnose the
  "dashboard shows zeros" class of issue end-to-end without flipping the
  global log level — it disambiguates between (a) the platform telling
  the agent a metric is disabled, (b) sysinfo returning zero on this host,
  and (c) the wire encoding masking real samples.

## [1.3.4] — 2026-05-04

### Fixed

- **Config fetch now unwraps the platform response envelope.** The platform
  returns `GET /api/agents/config` as `{"ok":true,"data":<AgentConfig>}`,
  but the agent was deserialising the envelope directly into `AgentConfig`
  and failing every config refresh with `Failed to parse config response`.
  The agent silently fell back to `safe_fallback()` (version `0`),
  triggering a `config_outdated` round-trip on every heartbeat and never
  picking up the real server-side config — including any metric toggles
  the workspace plan dictates. Fixed by parsing through an `Envelope<T>`
  wrapper and pulling out `data`.

## [1.3.3] — 2026-05-04

### Fixed

- **CPU usage no longer reports 0 % on every host.** `MetricsCollector::collect_inner`
  was issuing a single `refresh_cpu_all()` per heartbeat and immediately
  reading `global_cpu_usage()`. sysinfo's documented contract requires two
  `refresh_cpu_*` calls separated by at least
  `MINIMUM_CPU_UPDATE_INTERVAL` (~200 ms) per *sample* — relying on the
  previous tick's refresh from 60 s ago is unsupported and silently produces
  0 % on a number of Linux kernels (notably the ones running our CI
  runners). Each collect now does the canonical
  `refresh_cpu_usage → sleep → refresh_cpu_usage → read` dance. The 200 ms
  cost is paid once per heartbeat and is invisible against the 60 s tick.
- Switched both startup baseline and per-tick samples from `refresh_cpu_all`
  to the lighter `refresh_cpu_usage`; we never read frequency or per-CPU
  data, so the heavier call was wasted work.

## [1.3.2] — 2026-05-04

### Fixed

- **Heartbeats reach the platform again.** The agent has been advertising
  `protocol_version: 2` (binary wire format) in headers, but the platform's
  validation gate only accepted `protocol_version === 1` and rejected every
  heartbeat with `400 Unsupported protocol version`. Result: no
  `AgentSnapshot` writes, no rollups, and a completely blank dashboard
  (overview cards and per-agent details). The wire format itself was always
  correct; only the version integer was wrong.

### Changed

- **Single, unified wire protocol (v1 binary).** Pre-launch decision: there
  is now exactly one supported transport — the 32-byte little-endian binary
  frame over `application/octet-stream`, identified as `protocol_version: 1`.
  The legacy JSON heartbeat path has been removed from both the agent and the
  platform. `encode_heartbeat_v2` is now `encode_heartbeat`. The
  `ApiClient.use_binary` toggle and `send_heartbeat_json` fallback are gone.

### Added

- **Panic isolation around metrics collection.** `MetricsCollector::collect()`
  now returns `Result` and wraps the inner sysinfo refresh in
  `panic::catch_unwind`. A panic from `sysinfo` (quirky kernels, syscall
  surprises) can no longer kill the daemon — the heartbeat loop falls back to
  a zero-valued sample with cached identity and keeps reporting liveness.
- **`--check-config` diagnostic.** Validates the bearer token, fetches the
  agent config from the platform, and prints version / interval /
  missed_threshold / metric toggles. Exits non-zero on any failure — scriptable
  in install smoke tests.
- **`--test-heartbeat` diagnostic.** Sends exactly one heartbeat and prints
  the platform's response (config_outdated, uninstall, update). Used as a
  post-install verification step in `install.sh`.
- **Structured log lines.** Daemon logs are now formatted as
  `<ts> level=info component=<module> <message>` so operators can
  `grep component=heartbeat` / `grep level=error` without regex acrobatics.
  No new dependency.
- **Heartbeat sleep jitter.** Sleeps between heartbeats are now spread by
  ±10% so a fleet installed at the same minute doesn't hammer the platform
  on the same second every interval.
- **Tighter HTTP timeouts.** `connect_timeout` is now an explicit 5 s in
  addition to the existing 10 s overall request timeout, with a unit test
  pinning both bounds against accidental relaxations.
- **Extra systemd hardening.** `ProtectProc=invisible`, `ProcSubset=pid`,
  `RemoveIPC=yes`, `UMask=0077`, and a `SystemCallFilter` that allows
  `@system-service` while denying privileged / mount / module / debug /
  raw-io / reboot / swap / cpu-emulation / obsolete syscalls.
- **CI binary-size budget.** The Linux release build now fails CI if the
  unstripped binary exceeds 12 MiB — a regression guard against accidental
  `tokio` / `serde_yaml` / heavy-derive dependencies.

### Removed

- `src/wire.rs` and `src/sampler.rs`. Both were exploratory work, never
  declared in `main.rs`, and explicitly disabled for V1 by `CLAUDE.md §0.3`.
  The encoder used by every heartbeat lives in `http.rs::encode_heartbeat_v2`
  and is fully tested. The pre-cut tree is preserved on
  `archive/pre-v1-scope-cut-2026-04-30`.

## [1.1.2] — 2026-04-29

### Added

- **`423 Locked` (`AGENT_DISABLED`) handling.** The platform now distinguishes
  between a *disabled* agent (reversible, returns `423`) and a *decommissioned*
  agent (permanent, returns `410 Gone`). The agent recognises the new status
  in both the binary and JSON heartbeat code paths via a new
  `ApiError::Disabled` variant.

  When a heartbeat is rejected with `423`, the agent:

  - logs the disabled state clearly (no error spam),
  - resets the consecutive-unauthorized and consecutive-error counters so a
    later re-enable doesn't immediately trip the self-uninstall threshold,
  - sleeps for a fixed 5-minute backoff regardless of the configured
    heartbeat interval, and
  - **does not self-uninstall** — `trigger_self_uninstall()` remains reserved
    for `410 Gone` / `WORKSPACE_DISABLED` / repeated `401 Unauthorized`.

  Re-enabling the agent from the dashboard restores normal operation on the
  next heartbeat cycle without manual intervention on the host.

## [1.1.1] — 2026-04-29

### Removed

- **`--force-update` CLI flag** and `update::run_force_update()`. The
  heartbeat-driven force-update path (`update.forceUpdate=true` from the
  platform) is the single, audited way to bypass the Ed25519 check, and it
  is gated by workspace-owner auth on the dashboard. Carrying a parallel
  CLI flag duplicated the bypass surface for no real-world benefit and made
  the trust boundary harder to reason about.

The heartbeat path is unchanged: `try_apply_update(&UpdateInfo, force: bool)`
still skips Ed25519 only when the platform sets `force_update=true`, and
SHA-256 integrity is always verified.

## [1.1.0] — 2026-04-29

### Added

- **Force-update mode** for bootstrapping agents that were compiled without a
  `CONNLOG_SIGNING_PUBLIC_KEY`. Two entry points:
  - **`--force-update` CLI flag** (`sudo connlog-agent --force-update`) —
    fetches the latest GitHub release, verifies its SHA-256, and atomically
    replaces the installed binary while skipping Ed25519 verification. Useful
    for self-recovery on a single host.
  - **Platform-driven force-update** — the heartbeat response may now carry
    `update.forceUpdate: true`. When set, the agent applies the update on the
    next heartbeat cycle even if no signing key is compiled in. The flag is
    one-shot: the platform clears `pendingForceUpdate` once the request has
    been delivered. SHA-256 integrity is always verified — only the Ed25519
    check is bypassed, and only when explicitly authorised by the workspace.

### Changed

- `update::try_apply_update` now takes an explicit `force: bool` argument so
  call sites are forced to opt in to the bypass; the GitHub-poll path
  (`check_github_for_update`) always passes `false`.
- `stage_verified_update` gained a `skip_ed25519` parameter; when `true` the
  signature download and verification are skipped and a prominent warning is
  logged.

### Wire contract

- `UpdateInfo` (heartbeat → agent) gains an optional `forceUpdate: bool` field.
  Defaults to `false` and is backward-compatible with older platforms.

## [1.0.1] — 2026-04-29

### Changed

- **Self-uninstall threshold:** raised `MAX_UNAUTHORIZED_ATTEMPTS` from `10` to
  `50`. Only true `401 Unauthorized` responses count toward this counter —
  network failures, DNS errors, machine-down scenarios, and other transport
  errors are tracked separately in `consecutive_errors` and never trigger
  self-uninstall. This guarantees the agent only removes itself when the
  platform has authoritatively rejected the token (deleted agent, deleted
  workspace, revoked auth) and not because the host is briefly offline.
- **Tighter 401 backoff:** replaced the old exponential `60 × n` capped at
  3600 s with a linear `30 + 10 × n` capped at 120 s. A `401` is cheap on the
  platform side, so there's no reason to back off for hours; at the cap, 50
  attempts now complete in ≈ 95 minutes (down from ≈ 21 hours), so a revoked
  agent disappears from a host within ~1.5 h instead of nearly a day.

## [1.0.0] — 2026-04-28

First **stable** release. The wire protocol, update mechanism, and CLI are now
considered stable; breaking changes from this point on require a major bump.

### Added

- Comprehensive test suite (40 tests, up from 8) pinning:
  - heartbeat clamp boundaries (interval, missed-threshold, payload size),
  - the camelCase wire-contract with the platform (rejects snake_case),
  - `HeartbeatResponse` / `UpdateInfo` defaults,
  - `dev_mode` is omitted on the wire when `None`,
  - `escape_env_value` neutralises `$()`, backticks, `"; cmd; "`, and `\`,
  - the systemd unit runs unprivileged with all hardening flags,
  - the self-update `ExecStopPost` hook,
  - anti-rollback edge cases (`9.9.9 → 10.0.0`, `1.2.9 → 1.2.10`, two-/four-part
    rejection, `v`-prefix rejection, pre-release rejection),
  - the placeholder all-zero signing key is rejected.
- `User-Agent: connlog-agent/<version>` header on every outbound HTTP request.
- Hard caps on update-artifact downloads: 50 MB binary, 4 KB checksum,
  64 B signature; bodies read with `Read::take(cap+1)`.
- `require_https()` gate — binary, signature, and checksum URLs **must** be
  HTTPS; `http://` is refused.

### Changed

- **Breaking (operational, not protocol):** the agent no longer polls the
  GitHub Releases API directly. Update metadata now arrives exclusively in the
  heartbeat response from the platform, which proxies and caches the artifacts
  via `/api/agents/updates/<arch>/<kind>`. Existing v0.3.x agents continue to
  work — the proxy URLs are opaque HTTPS GETs, indistinguishable from GitHub.
  Removes the GitHub-rate-limit DoS vector.
- The hardcoded `"0.3.6"` test helper now sources its version from
  `env!("CARGO_PKG_VERSION")` so it can never drift from `Cargo.toml`.
- `check_github_for_update` retained as a `#[allow(dead_code)]` break-glass
  fallback; not invoked on any hot path.
- Replaced manual `len() % 2 != 0` with `len().is_multiple_of(2)`
  (clippy `manual_is_multiple_of` is now `-D warnings` clean).

### Security

- Bearer token is never rendered in `Debug` output (now pinned by a unit test).
- All systemd hardening flags (`NoNewPrivileges`, `ProtectSystem=strict`,
  `ProtectKernelModules`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`,
  empty `CapabilityBoundingSet`, `PrivateTmp`, `ProtectHome`) are pinned by
  unit tests so they cannot be silently weakened.
- Shell-injection guard for `agent.env` values (`escape_env_value`) is now
  fuzz-resistant against the classic break-out vectors.

## [0.3.6] — 2026-04-25

- Last pre-1.0 release. See git history for prior changes.

[1.23.2]: https://github.com/connlog/agent/compare/v1.23.1...v1.23.2
[1.23.1]: https://github.com/connlog/agent/compare/v1.23.0...v1.23.1
[1.23.0]: https://github.com/connlog/agent/compare/v1.22.1...v1.23.0
[1.22.1]: https://github.com/connlog/agent/compare/v1.22.0...v1.22.1
[1.22.0]: https://github.com/connlog/agent/compare/v1.21.0...v1.22.0
[1.21.0]: https://github.com/connlog/agent/compare/v1.20.0...v1.21.0
[1.20.0]: https://github.com/connlog/agent/compare/v1.19.0...v1.20.0
[1.19.0]: https://github.com/connlog/agent/compare/v1.18.0...v1.19.0
[1.18.0]: https://github.com/connlog/agent/compare/v1.17.1...v1.18.0
[1.17.1]: https://github.com/connlog/agent/compare/v1.17.0...v1.17.1
[1.17.0]: https://github.com/connlog/agent/compare/v1.16.0...v1.17.0
[1.16.0]: https://github.com/connlog/agent/compare/v1.15.1...v1.16.0
[1.15.1]: https://github.com/connlog/agent/compare/v1.15.0...v1.15.1
[1.15.0]: https://github.com/connlog/agent/compare/v1.14.1...v1.15.0
[1.14.1]: https://github.com/connlog/agent/compare/v1.14.0...v1.14.1
[1.14.0]: https://github.com/connlog/agent/compare/v1.13.0...v1.14.0
[1.13.0]: https://github.com/connlog/agent/compare/v1.12.0...v1.13.0
[1.12.0]: https://github.com/connlog/agent/compare/v1.11.0...v1.12.0
[1.11.0]: https://github.com/connlog/agent/compare/v1.10.0...v1.11.0
[1.10.0]: https://github.com/connlog/agent/compare/v1.9.0...v1.10.0
[1.9.0]: https://github.com/connlog/agent/compare/v1.8.5...v1.9.0
[1.8.5]: https://github.com/connlog/agent/compare/v1.8.4...v1.8.5
[1.8.4]: https://github.com/connlog/agent/compare/v1.8.3...v1.8.4
[1.8.3]: https://github.com/connlog/agent/compare/v1.8.2...v1.8.3
[1.8.2]: https://github.com/connlog/agent/compare/v1.8.1...v1.8.2
[1.8.1]: https://github.com/connlog/agent/compare/v1.8.0...v1.8.1
[1.8.0]: https://github.com/connlog/agent/compare/v1.7.0...v1.8.0
[1.7.0]: https://github.com/connlog/agent/compare/v1.6.1...v1.7.0
[1.6.1]: https://github.com/connlog/agent/compare/v1.6.0...v1.6.1
[1.6.0]: https://github.com/connlog/agent/compare/v1.5.1...v1.6.0
[1.5.1]: https://github.com/connlog/agent/compare/v1.5.0...v1.5.1
[1.5.0]: https://github.com/connlog/agent/compare/v1.4.1...v1.5.0
[1.4.1]: https://github.com/connlog/agent/compare/v1.4.0...v1.4.1
[1.4.0]: https://github.com/connlog/agent/compare/v1.3.8...v1.4.0
[1.3.8]: https://github.com/connlog/agent/compare/v1.0.0...v1.3.8
[1.0.0]: https://github.com/connlog/agent/compare/v0.3.6...v1.0.0
[0.3.6]: https://github.com/connlog/agent/releases/tag/v0.3.6
