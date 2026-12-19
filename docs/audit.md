# Find weak settings (`config_audit.py`)

## When to use it

- **Before a change window**: audit the backups to know which hardening commands to push.
- **During an incident on a network device**: audit the evidence copy to see what an attacker could have
  abused (Telnet, default SNMP, no logging), without touching the device again.
- **Regular compliance checks**: run it on all backups and keep the CSV as audit evidence.
- **In a pipeline**: `--fail-on high` returns a non-zero exit code if any HIGH finding exists.

## What it checks

| Area | Checks | Severity |
| --- | --- | --- |
| Management access | Telnet or all protocols on VTY, VTY without login, no VTY ACL, no idle timeout, SSH v2 not enforced, HTTP server on | High / Medium |
| Credentials | `enable password`, users with `password` instead of `secret`, type 7 strings, no enable secret, MD5 enable secret, no password encryption | High / Medium / Low |
| SNMP | Default communities (`public`, `private`), RW communities, no ACL, v1/v2c in use | High / Medium / Low |
| AAA and logging | No AAA, no remote syslog, no log timestamps, no NTP, no login brute-force protection | Medium / Low |
| Exposure | CDP on, IP source routing, no legal banner | Low |

Secrets are redacted in the report: evidence lines show `<redacted>` instead of hashes, passwords and community names.

## How to use it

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

