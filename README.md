# Cisco change, evidence and audit automation

Python tools I wrote from my work as a network administrator:

- **`cisco_push_config.py`** applies the same change to many Cisco IOS and ASA devices safely, and collects
  configuration evidence from them for audits and incident response.
- **`config_audit.py`** reads saved configurations offline and reports weak security settings, with the
  evidence line and the fix for each finding.

```mermaid
flowchart LR
    A[Devices] -->|collect / backup| B[cisco_push_config.py]
    B --> C[backups/ and evidence/]
    C --> D[config_audit.py]
    D --> E[Report: findings + fixes]
    E -->|hardening change, dry run first| B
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

### Tests

```bash
pip install pytest
python -m pytest -q tests
```

### Limits

Cisco IOS / IOS-XE syntax only (not ASA or NX-OS). It checks what is written in the configuration,
not the device's real state, and it does not replace a full benchmark such as the CIS Cisco IOS Benchmark.

## Tested on

The original push script was used on Cisco IOS routers and switches and Cisco ASA firewalls during my work as a network administrator. The current version (backup, dry run, collect mode) still needs to be re-tested on a lab device (Cisco CML, GNS3 or EVE-NG) — results to be added here.

## Possible improvements

- Read credentials from a vault instead of prompts
- Run devices in parallel with a thread pool
- Diff the new running-config against the backup and print only the change
- Add ASA and NX-OS checks to the audit, and map checks to the CIS benchmark items
