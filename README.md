# Network security automation for Cisco devices

Python tools for securing and investigating Cisco IOS / IOS-XE routers and switches, built from my work
as a network administrator and shaped by what I now do in a SOC: detection, incident response and DFIR.

Edge devices are a favourite target because they rarely run EDR and their logs are often not watched.
These tools cover the full loop: harden, watch for changes, and investigate when something looks wrong.

| Tool | Question it answers | When |
| --- | --- | --- |
| `cisco_push_config.py` | How do I change or collect from many devices safely? | Change windows, evidence collection |
| `config_audit.py` | Which devices have weak settings? | Before changes, compliance checks |
| `config_drift.py` | Did anyone change a device in a risky way since the approved baseline? | Every collection (scheduled) |
| `device_triage.py` | Is this device compromised, and what did the attacker do? | Incident response |

All four share one ruleset (`netsec_rules.py`) mapped to MITRE ATT&CK for Network Devices, and a
[playbook](docs/network-device-compromise-playbook.md) ties them together.

**Why these tools, and how attackers get around logs, AAA and backups:** see [docs/why-these-tools.md](docs/why-these-tools.md).

```mermaid
flowchart LR
    D[Devices] -->|collect / backup| P[cisco_push_config.py]
    P --> E[backups/ and evidence/]
    E --> A[config_audit.py<br/>weak settings]
    E --> R[config_drift.py<br/>risky changes vs baseline]
    R -->|JSON lines| S[(SIEM / Splunk)]
    S -->|alert| T[device_triage.py<br/>compromise triage]
    T --> IR[Playbook: contain, recover,<br/>new baseline]
    A -->|hardening change, dry run first| P
```

## Change and collection (`cisco_push_config.py`)

### What it does

| Mode | What happens on each device | Output |
| --- | --- | --- |
| `push` | Saves the running-config first, then applies the commands (or only prints them with `--dry-run`); `--save` writes memory | `backups/<ip>-<UTC time>.cfg`, `logs/` |
| `collect` | Runs read-only `show` commands you choose | `evidence/<ip>-<UTC time>.txt`, one timestamped section per command |

Every SSH session is logged to `logs/`. The run ends with a summary and a non-zero exit code if any
device failed, so it can be used in a pipeline.

### Why the safety features matter

- **Backup before change** gives a rollback point and a record of the device's state before the change.
- **Dry run** lets a reviewer see exactly what will be sent before a maintenance window.
- **Collect mode** preserves `show running-config`, `show logging` and `show users` from many devices
  quickly — the first thing you need when a network device is suspected of compromise. Outputs carry
  UTC timestamps so they can be put on an incident timeline.

### Usage

```bash
pip install netmiko
cp examples/devices.example.txt devices.txt      # your device IPs (git-ignored)
cp examples/commands.example.txt commands.txt    # your change (git-ignored)

python cisco_push_config.py push --devices devices.txt --commands commands.txt --dry-run
python cisco_push_config.py push --devices devices.txt --commands commands.txt --save
python cisco_push_config.py collect --devices devices.txt --show "show running-config" --show "show logging"
python cisco_push_config.py push --device-type cisco_asa --devices asa.txt --commands asa-change.txt
```

Credentials are prompted for and never written to disk (set `NET_USER` to skip the username prompt).
`devices.txt`, `commands.txt`, `logs/`, `backups/` and `evidence/` are git-ignored so real addresses
and configurations never reach the repository.


## Configuration audit (`config_audit.py`)

### When to use it

- **Before a change window**: audit the backups to know which hardening commands to push.
- **During an incident on a network device**: audit the evidence copy to see what an attacker could have
  abused (Telnet, default SNMP, no logging), without touching the device again.
- **Regular compliance checks**: run it on all backups and keep the CSV as audit evidence.
- **In a pipeline**: `--fail-on high` returns a non-zero exit code if any HIGH finding exists.

### What it checks

| Area | Checks | Severity |
| --- | --- | --- |
| Management access | Telnet or all protocols on VTY, VTY without login, no VTY ACL, no idle timeout, SSH v2 not enforced, HTTP server on | High / Medium |
| Credentials | `enable password`, users with `password` instead of `secret`, type 7 strings, no enable secret, MD5 enable secret, no password encryption | High / Medium / Low |
| SNMP | Default communities (`public`, `private`), RW communities, no ACL, v1/v2c in use | High / Medium / Low |
| AAA and logging | No AAA, no remote syslog, no log timestamps, no NTP, no login brute-force protection | Medium / Low |
| Exposure | CDP on, IP source routing, no legal banner | Low |

Secrets are redacted in the report: evidence lines show `<redacted>` instead of hashes, passwords and community names.

### How to use it

```bash
python config_audit.py examples/configs/                        # Markdown report on the samples
python config_audit.py backups/ --format csv --output audit.csv  # one row per finding
python config_audit.py evidence/ --min-severity medium           # hide low findings
python config_audit.py backups/ --fail-on high                   # exit 1 if any HIGH finding
```

On the two sample configurations, the weak branch switch gets 26 findings (7 high), and the hardened
core router gets none:

| Device | High | Medium | Low |
| --- | --- | --- | --- |
| BRANCH-SW01 (branch-sw01-weak.cfg) | 7 | 12 | 7 |
| CORE-RTR01 (core-rtr01-hardened.cfg) | 0 | 0 | 0 |

## Change and tamper detection (`config_drift.py`)

### When to use it

- **On a schedule** (for example every night): collect running-configs and compare them to the approved baseline.
  An attacker who adds an account, a tunnel or a packet capture shows up the next morning.
- **After a change window**: confirm that only the approved lines changed, then take a new baseline.
- **During an incident**: diff the device's config against its last known-good state.

### How it works

1. `baseline` stores the approved config of each device with its SHA-256, who approved it and the change ticket.
2. `check` removes noise (timestamps, byte counts), compares line by line with the parent context
   (`interface Tunnel9 :: tunnel destination ...`), and classifies every added or removed line.
3. Output as Markdown for a person, or JSON lines (one event per change) for a SIEM. `--fail-on high` stops a pipeline.
4. If someone edits the stored baseline, its hash no longer matches and the check reports `BASELINE-TAMPERED`.

| Rule | Example change | ATT&CK |
| --- | --- | --- |
| NEW-LOCAL-USER | `username cisco_support privilege 15 ...` added | T1136.001 |
| AAA-SERVER-CHANGE | TACACS+/RADIUS server address changed | T1556 |
| LOGGING-REMOVED | `logging host` removed | T1685 |
| ACL-PERMIT-ANY | `permit ip any any` added | T1686.002 |
| SNMP-COMMUNITY | SNMP community or trap host added | T1602.001 |
| PACKET-CAPTURE / TRAFFIC-MIRROR | `monitor capture`, SPAN/ERSPAN added | T1040 / T1020.001 |
| TUNNEL | `interface Tunnel` / `tunnel destination` added | T1090 |
| EEM-APPLET / CLEAR-LOGS | EEM applet that runs `clear logging` | T1053 / T1070 |
| BOOT-CHANGE / TFTP-BOOT | `boot system` changed | T1601 / T1542.005 |
| GUESTSHELL | Guest Shell or app hosting enabled | T1059 |

The full list is in [`netsec_rules.py`](netsec_rules.py). Secrets are redacted in every event.

### Usage

```bash
python config_drift.py baseline examples/drift/core-rtr01-baseline.cfg --approved-by "H. Belguendouz" --ticket CHG-1042
python config_drift.py check examples/drift/core-rtr01-2026-12-19.txt --min-severity low --show-diff
python config_drift.py check evidence/ --format jsonl --output /var/log/netdrift/drift.jsonl --fail-on high
```

### Sending events to Splunk

Point a Universal Forwarder at the JSON lines file (`sourcetype=_json`, or your own sourcetype with
`KV_MODE=json`), then for example:

```spl
index=network sourcetype=netdrift event_type=network_config_drift severity IN ("high","medium")
| stats values(rule_id) as rules values(line) as changes values(attack_technique) as attack by device
| sort - count
```

## Compromise triage (`device_triage.py`)

### When to use it

When a drift event, a syslog alert or an advisory makes you suspect a router or switch is compromised.
Follow the [playbook](docs/network-device-compromise-playbook.md): do not reload, do not save, collect first.

### Collect (live, read-only)

Runs 20+ `show` commands in order of volatility (clock, version, users, sessions, open ports, interfaces,
routes, ARP, NAT, VPN, packet captures, SPAN, EEM, processes, running and startup config, command history,
logs, file systems) plus `verify /md5` of the running image. One file per command, UTC timestamps,
a collection log and a SHA-256 manifest.

```bash
python device_triage.py collect --host 192.0.2.1 --out cases/CASE-2026-014/
```

### Analyze (offline)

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

### The sample case

`examples/triage/EDGE-RTR01_20261219T021500Z` is a fictional compromise built for testing (documentation
IP ranges, fake hashes): password spraying from `198.51.100.23` succeeds on a legacy `admin` account,
the attacker creates `cisco_support`, opens a GRE tunnel to `203.0.113.66`, starts a packet capture on the
inside interface, removes the syslog server, drops a hidden Tcl file and adds an EEM applet that clears
the logs every hour, without saving the config. The analyzer reports 29 high findings and rebuilds the sequence.

## Tests

```bash
pip install pytest
python -m pytest -q tests    # 21 tests: audit, drift and triage
```

## Limits

Cisco IOS / IOS-XE syntax only (not ASA or NX-OS). The audit and drift checks read what is written in the
configuration, not the device's real state. A modified operating system can hide changes from `show`
commands, which is why triage also checks the image hash. These tools do not replace a full benchmark
(CIS Cisco IOS) or the vendor's own forensic and integrity procedures.

## Tested on

The original push script was used on Cisco IOS routers and switches and Cisco ASA firewalls during my
work as a network administrator. The current versions of all four tools are tested on the sample
configurations and the sample triage case in `examples/`. Live collection still needs to be run against a
lab device (Cisco CML, GNS3 or EVE-NG); results to be added here.

## Possible improvements

- Read credentials from a vault instead of prompts
- Run devices in parallel with a thread pool
- Diff the new running-config against the backup and print only the change
- Add ASA, NX-OS and FortiOS support
- Map audit checks to the CIS benchmark items
- Sigma rules for the Cisco syslog messages used in triage
