#!/usr/bin/env python3
"""Compromise triage for Cisco IOS / IOS-XE routers and switches: live collection, then offline analysis.

  collect  run read-only forensic 'show' commands in order of volatility, one file per command,
           with UTC timestamps, a collection log and a SHA-256 manifest (chain of custody)
  analyze  read a collection folder offline and report indicators of compromise: unknown accounts,
           sessions from outside the management network, unsaved changes, tunnels, packet captures,
           EEM applets, risky commands in the command history, brute force and logins in the logs,
           unexpected listening ports, suspicious files in flash, and the image hash

Examples
  python device_triage.py collect --host 192.0.2.1 --out triage/
  python device_triage.py analyze triage/EDGE-RTR01_20261219T021500Z --mgmt-net 192.0.2.0/24 \\
      --allow-users netadmin --known-hash <hash from Cisco's software download page>

Credentials are prompted for and never stored. Commands are read-only.
Author: Hichem Belguendouz
"""
import argparse
import csv
import getpass
import hashlib
import ipaddress
import json
import os
import re
import sys
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

from netsec_rules import classify, normalise, redact

# (key, command), in order of volatility: sessions and connections first, storage last
COMMANDS = [
    ("clock", "show clock detail"),
    ("version", "show version"),
    ("users", "show users"),
    ("ssh", "show ssh"),
    ("tcp", "show tcp brief all"),
    ("open_ports", "show control-plane host open-ports"),
    ("ip_interfaces", "show ip interface brief"),
    ("route", "show ip route"),
    ("arp", "show ip arp"),
    ("nat", "show ip nat translations"),
    ("crypto", "show crypto session detail"),
    ("monitor_capture", "show monitor capture"),
    ("monitor_session", "show monitor session all"),
    ("eem", "show event manager policy registered"),
    ("processes", "show processes cpu sorted"),
    ("running_config", "show running-config"),
    ("startup_config", "show startup-config"),
    ("archive_log", "show archive log config all"),
    ("logging", "show logging"),
    ("files", "dir all-filesystems"),
]
SEVERITY_ORDER = {"high": 3, "medium": 2, "low": 1, "info": 0}
SCRIPT_EXT = (".tcl", ".py", ".sh", ".pl", ".lua")
RISKY_COMMANDS = [
    (r"^username ", "account created or changed", "T1136.001"),
    (r"^(no logging|clear logging|no archive)", "logging or history disabled or cleared", "T1685"),
    (r"^(monitor capture|ip traffic-export|monitor session)", "traffic capture or mirroring", "T1040"),
    (r"^event manager", "EEM applet configured", "T1053"),
    (r"^(interface Tunnel|tunnel destination)", "tunnel configured", "T1090"),
    (r"^(copy (tftp|ftp|http|https|scp):|boot system)", "file or image transfer / boot change", "T1105"),
    (r"^(snmp-server community|snmp-server user)", "SNMP access added", "T1602.001"),
    (r"permit (ip )?any", "permissive ACL entry", "T1686.002"),
    (r"^(debug|tclsh|guestshell)", "debug or shell access", "T1059.008"),
]


@dataclass
class Finding:
    check: str
    severity: str
    title: str
    detail: str
    attack: str = ""


def utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


# ---------------------------------------------------------------- collect
def collect(args) -> int:
    from netmiko import ConnectHandler  # only needed for live collection

    user = os.environ.get("NET_USER") or input("Username: ")
    password = getpass.getpass("Password: ")
    secret = getpass.getpass("Enable secret (empty if none): ")
    conn = ConnectHandler(device_type=args.device_type, host=args.host, username=user, password=password,
                          secret=secret, global_delay_factor=2)
    if secret:
        conn.enable()
    conn.send_command("terminal length 0")
    host = conn.find_prompt().strip("#>") or args.host
    out = Path(args.out) / f"{host}_{utc()}"
    out.mkdir(parents=True)
    log = (out / "collection.log").open("w")
    log.write(f"{datetime.now(timezone.utc).isoformat()} start host={args.host} prompt={host} collector={user}\n")

    commands = list(COMMANDS)
    for idx, (key, cmd) in enumerate(commands, 1):
        started = datetime.now(timezone.utc).isoformat()
        text = conn.send_command(cmd, read_timeout=args.timeout)
        (out / f"{idx:02d}_{key}.txt").write_text(f"# {cmd}\n# collected_utc {started}\n{text}\n")
        log.write(f"{started} {cmd}\n")
        print(f"  [{idx:02d}] {cmd}")
        if key == "version":
            m = re.search(r'System image file is "([^"]+)"', text)
            if m:
                commands.insert(idx, ("image_hash", f"verify /md5 {m.group(1)}"))
    conn.disconnect()
    log.write(f"{datetime.now(timezone.utc).isoformat()} end\n")
    log.close()

    with (out / "manifest.csv").open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["file", "bytes", "sha256"])
        for f in sorted(out.iterdir()):
            if f.name != "manifest.csv":
                w.writerow([f.name, f.stat().st_size, hashlib.sha256(f.read_bytes()).hexdigest()])
    manifest_hash = hashlib.sha256((out / "manifest.csv").read_bytes()).hexdigest()
    print(f"\nCollection: {out}\nSHA-256 of manifest.csv (write it on the custody form): {manifest_hash}")
    return 0


# ---------------------------------------------------------------- analyze
def read_output(folder: Path, key: str) -> str:
    hits = sorted(folder.glob(f"*_{key}.txt"))
    if not hits:
        return ""
    text = hits[0].read_text(errors="replace")
    return "\n".join(l for l in text.splitlines() if not l.startswith("# "))


def ips_in(text: str) -> list[str]:
    return re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)


def outside(ip: str, nets: list) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return bool(nets) and not any(addr in n for n in nets)


def analyze(folder: Path, mgmt_nets: list, allow_users: set, known_peers: set, known_hash: str) -> tuple[list[Finding], list[str]]:
    f: list[Finding] = []
    log_lines: list[str] = []
    history: list[str] = []
    running, startup = read_output(folder, "running_config"), read_output(folder, "startup_config")

    # integrity of the collection
    manifest = folder / "manifest.csv"
    if manifest.exists():
        for row in csv.DictReader(manifest.open()):
            p = folder / row["file"]
            if p.exists() and hashlib.sha256(p.read_bytes()).hexdigest() != row["sha256"]:
                f.append(Finding("COLLECTION-INTEGRITY", "high", "Collected file changed after collection", row["file"]))
    else:
        f.append(Finding("COLLECTION-INTEGRITY", "medium", "No manifest.csv: integrity of this collection cannot be shown", str(folder)))

    # accounts
    for user in re.findall(r"^username (\S+)", running, re.M):
        if allow_users and user not in allow_users:
            f.append(Finding("UNKNOWN-ACCOUNT", "high", "Local account not in the approved list", user, "T1136.001"))

    # live sessions
    for line in read_output(folder, "users").splitlines():
        for ip in ips_in(line):
            if outside(ip, mgmt_nets):
                f.append(Finding("SESSION-OUTSIDE-MGMT", "high", "Active session from outside the management network",
                                 " ".join(line.split()), "T1078"))

    # running vs startup: changes not yet saved, or saved config hiding the live one
    if running and startup:
        old, new = normalise(startup), normalise(running)
        added = [l for l in new if l not in set(old)]
        removed = [l for l in old if l not in set(new)]
        if added or removed:
            f.append(Finding("RUNNING-NE-STARTUP", "medium", "Running config differs from startup config",
                             f"{len(added)} line(s) only in running, {len(removed)} only in startup"))
        for change, lines in (("added", added), ("removed", removed)):
            for line in lines:
                for r in classify(line, change):
                    where = "only in running-config" if change == "added" else "only in startup-config"
                    f.append(Finding(f"UNSAVED-{r.rule_id}", r.severity, f"{r.title} ({where})", redact(line), r.attack))

    # tunnels and VPN peers
    for dest in re.findall(r"^\s*tunnel destination (\S+)", running, re.M):
        if dest not in known_peers:
            f.append(Finding("UNKNOWN-TUNNEL-PEER", "high", "Tunnel to a peer not in the known list", dest, "T1090"))
    crypto = read_output(folder, "crypto")
    for ip in set(re.findall(r"Peer (\d+\.\d+\.\d+\.\d+)", crypto)):
        if ip not in known_peers:
            f.append(Finding("UNKNOWN-VPN-PEER", "high", "VPN session with an unknown peer", ip, "T1090"))

    # capture, mirroring, EEM
    cap = read_output(folder, "monitor_capture")
    for name in re.findall(r"Status Information for Capture (\S+)", cap):
        f.append(Finding("PACKET-CAPTURE", "high", "Packet capture defined on the device", name, "T1040"))
    if re.search(r"Status\s*:\s*Active", cap):
        f.append(Finding("PACKET-CAPTURE-ACTIVE", "high", "A packet capture is running now", "show monitor capture", "T1040"))
    if re.search(r"^Session \d+", read_output(folder, "monitor_session"), re.M):
        f.append(Finding("TRAFFIC-MIRROR", "high", "SPAN/RSPAN/ERSPAN session configured", "show monitor session all", "T1020.001"))
    for line in read_output(folder, "eem").splitlines():
        if re.match(r"^\d+\s+(applet|script)", line.strip()):
            f.append(Finding("EEM-POLICY", "medium", "EEM policy registered (check what it runs)", " ".join(line.split()), "T1053"))

    # command history
    for line in read_output(folder, "archive_log").splitlines():
        m = re.match(r"\s*(\d+)\s+(\d+)\s+(\S+)\s+\|(.*)", line)
        if not m:
            continue
        who, cmd = m.group(3), m.group(4).strip()
        history.append(f"#{m.group(1):>3}  {who:<22} {redact(cmd)}")
        for pattern, why, attack in RISKY_COMMANDS:
            if re.search(pattern, cmd):
                f.append(Finding("RISKY-COMMAND", "high", f"Command history: {why}", f"{who}: {redact(cmd)}", attack))
                break

    # logs: failed and successful logins, configuration events
    logging = read_output(folder, "logging")
    failed = Counter(re.findall(r"LOGIN_FAILED.*?\[Source: ([\d.]+)\]", logging))
    for src, n in failed.items():
        sev = "high" if n >= 5 else "medium"
        f.append(Finding("LOGIN-FAILURES", sev, f"{n} failed logins from one source", src, "T1110"))
    for line in logging.splitlines():
        if re.search(r"%SEC_LOGIN-5-LOGIN_SUCCESS|%SYS-5-CONFIG_I|%SEC_LOGIN-4-LOGIN_FAILED|%SYS-5-RELOAD|%PARSER-5-CFGLOG", line):
            log_lines.append(line.strip())
        m = re.search(r"LOGIN_SUCCESS.*?\[user: (\S+?)\].*?\[Source: ([\d.]+)\]", line)
        if m and outside(m.group(2), mgmt_nets):
            f.append(Finding("LOGIN-OUTSIDE-MGMT", "high", "Successful login from outside the management network",
                             f"{m.group(1)} from {m.group(2)}", "T1078.003"))
            if m.group(2) in failed:
                f.append(Finding("BRUTE-FORCE-SUCCESS", "high", "Successful login after failed attempts from the same source",
                                 f"{m.group(1)} from {m.group(2)}", "T1110"))

    # exposed services
    for line in read_output(folder, "open_ports").splitlines():
        m = re.search(r"\*:(\d+)\s+\S+\s+(.*?)\s+LISTEN", line)
        if m and m.group(1) in {"23", "80", "443", "8080", "8443"}:
            f.append(Finding("OPEN-PORT", "medium", f"Management service listening on TCP {m.group(1)}", m.group(2).strip(), "T1190"))

    # file system
    version = read_output(folder, "version")
    image = re.search(r'System image file is "(?:\S+:)?/?([^"]+)"', version)
    image_name = image.group(1).split("/")[-1] if image else ""
    for line in read_output(folder, "files").splitlines():
        m = re.search(r"\s(\S+)$", line.strip())
        if not m or not re.match(r"\s*\d+\s+[-drwx]{4}", line):
            continue
        name = m.group(1)
        if name.lower().endswith(SCRIPT_EXT) or (name.startswith(".") and name not in {".", ".."}):
            f.append(Finding("SUSPICIOUS-FILE", "medium", "Script or hidden file in device storage", " ".join(line.split()), "T1105"))
        elif name.lower().endswith((".bin", ".pkg")) and image_name and name != image_name and "packages" not in name:
            f.append(Finding("EXTRA-IMAGE", "low", "Image file that is not the running image", name, "T1601"))

    # image integrity
    verify = read_output(folder, "image_hash")
    m = re.search(r"=\s*([0-9a-fA-F]{32,128})", verify)
    if m and known_hash:
        if m.group(1).lower() != known_hash.lower():
            f.append(Finding("IMAGE-HASH-MISMATCH", "high", "Running image hash differs from the known-good hash", m.group(1), "T1601.001"))
    elif m:
        f.append(Finding("IMAGE-HASH-UNCHECKED", "info", "Image hash recorded; compare it with the hash on Cisco's download page", m.group(1)))
    timeline = []
    if log_lines:
        timeline += ["-- device log (show logging), device time --"] + log_lines
    if history:
        timeline += ["", "-- command history (show archive log config all), in order, no timestamps --"] + history
    return f, timeline


def to_markdown(folder: Path, findings: list[Finding], timeline: list[str], clock: str) -> str:
    count = Counter(x.severity for x in findings)
    lines = [f"# Network device triage: {folder.name}", "",
             f"Device clock at collection: `{clock or 'not collected'}`", "",
             "| High | Medium | Low | Info |", "| --- | --- | --- | --- |",
             f"| {count['high']} | {count['medium']} | {count['low']} | {count['info']} |", "",
             "## Findings", "", "| Severity | Check | Finding | Detail | ATT&CK |", "| --- | --- | --- | --- | --- |"]
    for x in sorted(findings, key=lambda x: -SEVERITY_ORDER[x.severity]):
        lines.append(f"| {x.severity.upper()} | {x.check} | {x.title} | `{x.detail}` | {x.attack} |")
    if timeline:
        lines += ["", "## Timeline material", "", "Log lines and command history, as recorded by the device:", "", "```text"] + timeline + ["```"]
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("collect", help="live, read-only collection from one device")
    c.add_argument("--host", required=True)
    c.add_argument("--out", default="triage")
    c.add_argument("--device-type", default="cisco_ios")
    c.add_argument("--timeout", type=int, default=120)
    a = sub.add_parser("analyze", help="offline analysis of a collection folder")
    a.add_argument("folder", type=Path)
    a.add_argument("--mgmt-net", action="append", default=[], help="management network in CIDR (repeatable)")
    a.add_argument("--allow-users", default="", help="comma-separated approved local accounts")
    a.add_argument("--known-peers", default="", help="comma-separated approved tunnel/VPN peers")
    a.add_argument("--known-hash", default="", help="known-good image hash from the vendor")
    a.add_argument("--format", choices=["markdown", "json"], default="markdown")
    a.add_argument("--output", type=Path)
    a.add_argument("--fail-on", choices=["high", "medium", "low"])
    args = ap.parse_args()

    if args.cmd == "collect":
        return collect(args)

    nets = [ipaddress.ip_network(n, strict=False) for n in args.mgmt_net]
    users = {u for u in args.allow_users.split(",") if u}
    peers = {p for p in args.known_peers.split(",") if p}
    findings, timeline = analyze(args.folder, nets, users, peers, args.known_hash)
    clock = read_output(args.folder, "clock").strip().splitlines()[0] if read_output(args.folder, "clock").strip() else ""
    if args.format == "json":
        report = json.dumps({"collection": args.folder.name, "device_clock": clock,
                             "findings": [asdict(x) for x in findings], "timeline": timeline}, indent=2)
    else:
        report = to_markdown(args.folder, findings, timeline, clock)
    if args.output:
        args.output.write_text(report)
        print(f"{len(findings)} findings written to {args.output}")
    else:
        print(report, end="")
    if args.fail_on and any(SEVERITY_ORDER[x.severity] >= SEVERITY_ORDER[args.fail_on] for x in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
