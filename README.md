# Cisco change and evidence automation (Netmiko)

A small Python tool I wrote and used as a network administrator to apply the same change to many
Cisco IOS and ASA devices safely, and to collect configuration evidence from them for audits and
incident response.

## What it does

| Mode | What happens on each device | Output |
| --- | --- | --- |
| `push` | Saves the running-config first, then applies the commands (or only prints them with `--dry-run`); `--save` writes memory | `backups/<ip>-<UTC time>.cfg`, `logs/` |
| `collect` | Runs read-only `show` commands you choose | `evidence/<ip>-<UTC time>.txt`, one timestamped section per command |

Every SSH session is logged to `logs/`. The run ends with a summary and a non-zero exit code if any
device failed, so it can be used in a pipeline.

## Why the safety features matter

- **Backup before change** gives a rollback point and a record of the device's state before the change.
- **Dry run** lets a reviewer see exactly what will be sent before a maintenance window.
- **Collect mode** preserves `show running-config`, `show logging` and `show users` from many devices
  quickly — the first thing you need when a network device is suspected of compromise. Outputs carry
  UTC timestamps so they can be put on an incident timeline.

## Usage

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

## Tested on

The original push script was used on Cisco IOS routers and switches and Cisco ASA firewalls during my work as a network administrator. The current version (backup, dry run, collect mode) still needs to be re-tested on a lab device (Cisco CML, GNS3 or EVE-NG) — results to be added here.

## Possible improvements

- Read credentials from a vault instead of prompts
- Run devices in parallel with a thread pool
- Diff the new running-config against the backup and print only the change
