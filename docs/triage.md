# Investigate a hacked device (`device_triage.py`)

## When to use it

When a drift event, a syslog alert or an advisory makes you suspect a router or switch is compromised.
Follow the [playbook](network-device-compromise-playbook.md): do not reload, do not save, collect first.

## Collect (live, read-only)

Runs 20+ `show` commands in order of volatility (clock, version, users, sessions, open ports, interfaces,
routes, ARP, NAT, VPN, packet captures, SPAN, EEM, processes, running and startup config, command history,
logs, file systems) plus `verify /md5` of the running image. One file per command, UTC timestamps,
a collection log and a SHA-256 manifest.

```bash
python device_triage.py collect --host 192.0.2.1 --out cases/CASE-2026-014/
```

## Analyze (offline)

```bash
python device_triage.py analyze examples/triage/EDGE-RTR01_20261219T021500Z \
    --mgmt-net 192.0.2.0/24 --allow-users netadmin --known-hash 5f2a9c41d0e7b8836a1c4f0e92d7b3aa
```

| Check | What it looks for |
| --- | --- |
| Collection integrity | Files changed after collection (manifest hashes) |
| Accounts and sessions | Local users not in the approved list; sessions and logins from outside the management network |
| Brute force | Failed logins per source, and success from a source that failed before |
| Running vs startup | Risky changes made live but not saved (or the reverse) |
| Tunnels and VPN | Tunnel or VPN peers not in the approved list |
| Collection by the attacker | Packet captures (running or defined), SPAN/ERSPAN |
| Persistence | EEM policies, Tcl/Python/hidden files in flash, extra images |
| Command history | Risky commands in `show archive log config all`, with the user who typed them |
| Exposure | Telnet or web management listening |
| Image integrity | Running image hash vs the vendor's known-good hash |

The report ends with timeline material: login and configuration log lines, then the command history in order.

## The sample case

`examples/triage/EDGE-RTR01_20261219T021500Z` is a fictional compromise built for testing (documentation
IP ranges, fake hashes): password spraying from `198.51.100.23` succeeds on a legacy `admin` account,
the attacker creates `cisco_support`, opens a GRE tunnel to `203.0.113.66`, starts a packet capture on the
inside interface, removes the syslog server, drops a hidden Tcl file and adds an EEM applet that clears
the logs every hour, without saving the config. The analyzer reports 29 high findings and rebuilds the sequence.

