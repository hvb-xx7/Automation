#!/usr/bin/env python3
"""Push a configuration change, or collect evidence, across many Cisco IOS/ASA devices over SSH.

Modes
  push     back up the running-config, apply the commands, optionally save (write memory)
  collect  run read-only show commands and save the output per device (for audits or incidents)

Examples
  python cisco_push_config.py push --devices devices.txt --commands commands.txt --dry-run
  python cisco_push_config.py push --devices devices.txt --commands commands.txt --save
  python cisco_push_config.py collect --devices devices.txt \
      --show "show running-config" --show "show logging" --show "show users"

Credentials are prompted for (never stored). Set NET_USER to skip the username prompt.
Author: Hichem Belguendouz
"""
import argparse
import getpass
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from netmiko import ConnectHandler, NetmikoAuthenticationException, NetmikoTimeoutException


def read_lines(path: str) -> list[str]:
    """Non-empty lines, ignoring comments that start with '#'."""
    return [l.rstrip() for l in Path(path).read_text().splitlines() if l.strip() and not l.lstrip().startswith("#")]


def stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def connect(ip: str, args, creds: dict):
    params = {
        "device_type": args.device_type,
        "host": ip,
        "username": creds["user"],
        "password": creds["password"],
        "secret": creds["secret"],
        "global_delay_factor": 2,
        "session_log": str(Path("logs") / f"{ip}-{stamp()}.log"),
    }
    conn = ConnectHandler(**params)
    if creds["secret"]:
        conn.enable()
    return conn


def do_push(conn, ip: str, args, commands: list[str]) -> None:
    backup = Path("backups") / f"{ip}-{stamp()}.cfg"
    backup.write_text(conn.send_command("show running-config", read_timeout=60))
    print(f"    backup saved: {backup}")
    if args.dry_run:
        print("    dry run, commands NOT sent:")
        for c in commands:
            print(f"      {c}")
        return
    print(conn.send_config_set(commands))
    if args.save:
        print(conn.save_config())


def do_collect(conn, ip: str, args) -> None:
    out = Path("evidence") / f"{ip}-{stamp()}.txt"
    with out.open("w") as fh:
        for cmd in args.show:
            fh.write(f"===== {cmd} @ {datetime.now(timezone.utc).isoformat()} =====\n")
            fh.write(conn.send_command(cmd, read_timeout=60) + "\n")
    print(f"    evidence saved: {out}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=["push", "collect"])
    ap.add_argument("--devices", required=True, help="file with one device IP per line")
    ap.add_argument("--commands", help="push mode: file with configuration commands")
    ap.add_argument("--show", action="append", default=[], help="collect mode: show command (repeatable)")
    ap.add_argument("--device-type", default="cisco_ios", help="netmiko type, e.g. cisco_ios, cisco_asa")
    ap.add_argument("--dry-run", action="store_true", help="push mode: back up and print, send nothing")
    ap.add_argument("--save", action="store_true", help="push mode: write memory after the change")
    args = ap.parse_args()

    if args.mode == "push" and not args.commands:
        ap.error("push mode needs --commands")
    if args.mode == "collect" and not args.show:
        ap.error("collect mode needs at least one --show")

    devices = read_lines(args.devices)
    commands = read_lines(args.commands) if args.mode == "push" else []
    for d in ("logs", "backups", "evidence"):
        Path(d).mkdir(exist_ok=True)

    creds = {
        "user": os.environ.get("NET_USER") or input("Username: "),
        "password": getpass.getpass("Password: "),
        "secret": getpass.getpass("Enable secret (blank if none): "),
    }

    failed = []
    for ip in devices:
        print(f"[+] {ip}")
        try:
            conn = connect(ip, args, creds)
            try:
                do_push(conn, ip, args, commands) if args.mode == "push" else do_collect(conn, ip, args)
            finally:
                conn.disconnect()
        except NetmikoAuthenticationException:
            print("    authentication failed")
            failed.append(ip)
        except NetmikoTimeoutException:
            print("    unreachable (timeout)")
            failed.append(ip)
        except Exception as exc:  # keep going on any other device error
            print(f"    error: {exc}")
            failed.append(ip)

    print(f"\nDone: {len(devices) - len(failed)}/{len(devices)} succeeded")
    if failed:
        print("Failed: " + ", ".join(failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
