# Cisco Network Security Tools

Python tools to **protect, monitor and investigate** Cisco routers and switches.

Routers and switches are often a blind spot: they have no antivirus, and their logs are not always watched.
An attacker who gets in can add an account, open a tunnel or copy traffic without anyone noticing.
These tools help find that.

## The tools

| Step | Tool | What it does |
| --- | --- | --- |
| 1. Check | `config_audit.py` | Finds weak settings in a config (Telnet on, SNMP "public", no logging…) |
| 2. Watch | `config_drift.py` | Compares today's config with a saved "good" copy and alerts on risky changes |
| 3. Investigate | `device_triage.py` | When a device may be hacked: collects evidence and shows what the attacker did |
| Helper | `cisco_push_config.py` | Pushes the same change to many devices, or collects their configs |

```mermaid
flowchart LR
    A["1. Check<br/>config_audit.py"] --> B["2. Watch<br/>config_drift.py"]
    B -->|risky change| C["3. Investigate<br/>device_triage.py"]
```

## Try it in 2 minutes

No router needed: the `examples/` folder has sample data.

```bash
git clone https://github.com/hvb-xx7/Automation.git && cd Automation

# 1. Check: weak settings in two sample configs
python config_audit.py examples/configs/

# 2. Watch: save a good copy, then compare a later config that an attacker changed
python config_drift.py baseline examples/drift/core-rtr01-baseline.cfg
python config_drift.py check examples/drift/core-rtr01-2026-12-19.txt

# 3. Investigate: analyse evidence collected from a hacked router
python device_triage.py analyze examples/triage/EDGE-RTR01_20261219T021500Z \
    --mgmt-net 192.0.2.0/24 --allow-users netadmin
```

What you will see:

- **Check:** the weak switch has 26 problems, the hardened router has none.
- **Watch:** new account, open ACL, tunnel to an unknown IP, packet capture, logging removed.
- **Investigate:** password guessing, then a successful login, then the attacker's changes, in order.

All sample data is fictional (documentation IP ranges, fake password hashes).

## More details

| Page | Content |
| --- | --- |
| [Find weak settings](docs/audit.md) | What the audit checks, options |
| [Detect risky changes](docs/drift.md) | How the comparison works, rules, sending alerts to Splunk |
| [Investigate a hacked device](docs/triage.md) | What is collected, what is checked, the sample case |
| [Push changes and collect](docs/push-and-collect.md) | Backup, dry run, collect mode |
| [Playbook](docs/network-device-compromise-playbook.md) | What to do, step by step, if a router is hacked |
| [Why these tools](docs/why-these-tools.md) | The problem, and how attackers get around logs and backups |

## Requirements and tests

Python 3.10+. `netmiko` is only needed to connect to real devices (`pip install netmiko`).

```bash
pip install pytest
python -m pytest -q tests
```

## Limits

Cisco IOS / IOS-XE only. Tested on the sample data; live collection still needs testing on a lab device
(GNS3, CML or EVE-NG).
