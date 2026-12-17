#!/bin/sh
# Stop it before its files go; the settings, the state and the user stay
# for a reinstall (remove /usr/local/etc/connlog and /var/db/connlog by hand).
service connlog_agent onestop >/dev/null 2>&1 || true
# A deletion, not an upgrade (pkg runs the old package's pre-deinstall on an
# upgrade too, with PKG_UPGRADE set): tell ConnLog, so the server shows as
# Uninstalled instead of down and alerting. After the stop, as a heartbeat
# after the notice would read as a reinstall. Best-effort: a pkg older than
# PKG_UPGRADE marks an upgraded agent uninstalled until its next heartbeat,
# which carries on as a reinstall on the same machine.
if [ -z "${PKG_UPGRADE}" ] && [ -x /usr/local/bin/connlog-agent ]; then
	/usr/local/bin/connlog-agent notify-uninstall || true
fi
exit 0
