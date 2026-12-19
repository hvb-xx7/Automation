# Detect risky changes (`config_drift.py`)

## When to use it

- **On a schedule** (for example every night): collect running-configs and compare them to the approved baseline.
  An attacker who adds an account, a tunnel or a packet capture shows up the next morning.
- **After a change window**: confirm that only the approved lines changed, then take a new baseline.
- **During an incident**: diff the device's config against its last known-good state.

## How it works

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

The full list is in [`netsec_rules.py`](../netsec_rules.py). Secrets are redacted in every event.

## Usage

```bash
python config_drift.py baseline examples/drift/core-rtr01-baseline.cfg --approved-by "H. Belguendouz" --ticket CHG-1042
python config_drift.py check examples/drift/core-rtr01-2026-12-19.txt --min-severity low --show-diff
python config_drift.py check evidence/ --format jsonl --output /var/log/netdrift/drift.jsonl --fail-on high
```

## Sending events to Splunk

Point a Universal Forwarder at the JSON lines file (`sourcetype=_json`, or your own sourcetype with
`KV_MODE=json`), then for example:

```spl
index=network sourcetype=netdrift event_type=network_config_drift severity IN ("high","medium")
| stats values(rule_id) as rules values(line) as changes values(attack_technique) as attack by device
| sort - count
```

