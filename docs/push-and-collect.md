# Push changes and collect evidence (`cisco_push_config.py`)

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


