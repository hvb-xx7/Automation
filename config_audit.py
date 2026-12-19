#!/usr/bin/env python3
"""Audit Cisco IOS configurations for weak security settings, offline.

Reads saved configurations (the backups/ and evidence/ files written by cisco_push_config.py, or any
'show running-config' output) and reports settings that weaken the device: clear-text management,
weak or reversible passwords, default SNMP communities, missing logging, open VTY lines, and more.

Nothing connects to a device: the audit works only on files, so it can run on evidence copies
during an incident or on backups before a change window.

Examples
  python config_audit.py examples/configs/
  python config_audit.py backups/ --format csv --output audit.csv
  python config_audit.py router1.cfg --format json
  python config_audit.py backups/ --fail-on high      # non-zero exit if any HIGH finding (CI / pipelines)

Author: Hichem Belguendouz
"""
import argparse
import csv
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

SEVERITY_ORDER = {"high": 3, "medium": 2, "low": 1}


@dataclass
class Finding:
    file: str
    check: str
    severity: str
    title: str
    evidence: str
    fix: str


class Config:
    """A running-config split into top-level lines and their indented children."""

    def __init__(self, text: str):
        self.lines = [l.rstrip() for l in text.splitlines()]
        self.blocks: list[tuple[str, list[str]]] = []
        for line in self.lines:
            if not line.strip() or line.startswith("!"):
                continue
            if line[0] in " \t":
                if self.blocks:
                    self.blocks[-1][1].append(line.strip())
            else:
                self.blocks.append((line.strip(), []))

    def top(self) -> list[str]:
        return [parent for parent, _ in self.blocks]

    def has(self, pattern: str) -> bool:
        return any(re.search(pattern, t) for t in self.top())

    def matching(self, pattern: str) -> list[str]:
        return [t for t in self.top() if re.search(pattern, t)]

    def sections(self, pattern: str) -> list[tuple[str, list[str]]]:
        return [(p, c) for p, c in self.blocks if re.search(pattern, p)]


def looks_like_ios(text: str) -> bool:
    return bool(re.search(r"^(hostname|interface|line vty|version \d)", text, re.M))


def audit(cfg: Config, name: str) -> list[Finding]:
    out: list[Finding] = []

    def add(check, severity, title, evidence, fix):
        out.append(Finding(name, check, severity, title, evidence, fix))

    # --- management access -------------------------------------------------------------------
    vtys = cfg.sections(r"^line vty")
    for parent, children in vtys:
        transport = [c for c in children if c.startswith("transport input")]
        if not transport:
            add("VTY-TRANSPORT", "high", "VTY lines accept every protocol (no 'transport input')", parent,
                "line vty ... / transport input ssh")
        elif re.search(r"\b(telnet|all)\b", transport[-1]):
            add("VTY-TELNET", "high", "Telnet allowed on VTY lines (clear-text management)",
                f"{parent} / {transport[-1]}", "transport input ssh")
        if not any(c.startswith("access-class") for c in children):
            add("VTY-ACL", "medium", "VTY lines not restricted to a management network", parent,
                "access-class <mgmt-acl> in")
        timeouts = [c for c in children if c.startswith("exec-timeout")]
        if any(re.fullmatch(r"exec-timeout 0( 0)?", t) for t in timeouts):
            add("VTY-TIMEOUT", "medium", "Idle sessions never time out", f"{parent} / {timeouts[-1]}",
                "exec-timeout 10 0")
        if any(c == "no login" for c in children):
            add("VTY-NOLOGIN", "high", "VTY lines allow access without authentication", f"{parent} / no login",
                "login local  (or login authentication <list> with AAA)")
    if vtys and not cfg.has(r"^ip ssh version 2"):
        add("SSH-V2", "medium", "SSH version 2 not enforced", "missing: ip ssh version 2", "ip ssh version 2")
    if cfg.has(r"^ip http server") and not cfg.has(r"^no ip http server"):
        add("HTTP-SERVER", "medium", "Clear-text HTTP management server enabled", "ip http server",
            "no ip http server  (use ip http secure-server only if web management is needed)")

    # --- credentials ---------------------------------------------------------------------------
    for line in cfg.matching(r"^enable password"):
        add("ENABLE-PASSWORD", "high", "Enable password stored with weak or reversible encoding",
            redact(line), "no enable password / enable algorithm-type scrypt secret <password>")
    if not cfg.has(r"^enable (secret|algorithm-type)"):
        add("ENABLE-SECRET", "medium", "No enable secret configured", "missing: enable secret",
            "enable algorithm-type scrypt secret <password>")
    for line in cfg.matching(r"^enable secret 5 "):
        add("ENABLE-MD5", "low", "Enable secret uses MD5 (type 5)", redact(line),
            "enable algorithm-type scrypt secret <password>  (type 9)")
    for line in cfg.matching(r"^username \S+ .*\bpassword\b"):
        add("USER-PASSWORD", "high", "Local user stored with 'password' instead of 'secret'", redact(line),
            "username <name> algorithm-type scrypt secret <password>")
    if not cfg.has(r"^service password-encryption"):
        add("PASSWORD-ENCRYPTION", "medium", "'service password-encryption' not enabled",
            "missing: service password-encryption", "service password-encryption")
    type7 = [l.strip() for l in cfg.lines if re.search(r"\b(password|key) 7 [0-9A-Fa-f]+", l)]
    if type7:
        add("TYPE7", "medium", f"{len(type7)} credential(s) stored as type 7 (trivially reversible)",
            redact(type7[0]), "replace with 'secret' (type 8/9) where the feature supports it")

    # --- AAA, logging, time -----------------------------------------------------------------------
    if not cfg.has(r"^aaa new-model"):
        add("AAA", "medium", "AAA not enabled (no central authentication or accounting)",
            "missing: aaa new-model", "aaa new-model + TACACS+/RADIUS for authentication and accounting")
    if not cfg.has(r"^logging (host )?\d+\.\d+\.\d+\.\d+"):
        add("SYSLOG", "medium", "No remote syslog server: logs are lost if the device is wiped",
            "missing: logging host", "logging host <siem-collector>")
    if not cfg.has(r"^service timestamps log datetime"):
        add("LOG-TIMESTAMPS", "low", "Log messages lack date/time timestamps",
            "missing: service timestamps log datetime", "service timestamps log datetime msec localtime show-timezone")
    if not cfg.has(r"^ntp server"):
        add("NTP", "low", "No NTP server: timestamps cannot be trusted on an incident timeline",
            "missing: ntp server", "ntp server <time-source>")
    if not cfg.has(r"^login block-for"):
        add("LOGIN-BLOCK", "low", "No protection against password brute force on login",
            "missing: login block-for", "login block-for 120 attempts 5 within 60")

    # --- SNMP ---------------------------------------------------------------------------------------
    for line in cfg.matching(r"^snmp-server community "):
        parts = line.split()
        community = parts[2] if len(parts) > 2 else ""
        if community.lower() in {"public", "private", "cisco"}:
            add("SNMP-DEFAULT", "high", f"Default SNMP community '{community}'", line,
                "remove it; use SNMPv3 (snmp-server group ... v3 priv)")
        else:
            add("SNMP-V2C", "low", "SNMPv1/v2c community in use (clear text)", redact_snmp(line),
                "migrate to SNMPv3 with authPriv")
        if "RW" in parts:
            add("SNMP-RW", "high", "SNMP community with write access", redact_snmp(line),
                "remove RW communities; manage configuration over SSH")
        # syntax: snmp-server community <name> [view <v>] [RO|RW] [ipv6 <acl>] [<acl>]
        mode_idx = next((i for i, p in enumerate(parts) if p in ("RO", "RW")), None)
        has_acl = mode_idx is not None and len(parts) > mode_idx + 1
        if not has_acl:
            add("SNMP-ACL", "medium", "SNMP community not restricted by an ACL", redact_snmp(line),
                "snmp-server community <name> RO <mgmt-acl>")

    # --- exposure and hygiene ---------------------------------------------------------------------
    if not cfg.has(r"^no cdp run"):
        add("CDP", "low", "CDP enabled globally (leaks platform and version to neighbours)",
            "missing: no cdp run", "no cdp run  (or 'no cdp enable' on untrusted interfaces)")
    if not cfg.has(r"^no ip source-route"):
        add("SOURCE-ROUTE", "low", "IP source routing not disabled", "missing: no ip source-route",
            "no ip source-route")
    if not cfg.has(r"^banner (login|motd)"):
        add("BANNER", "low", "No legal warning banner", "missing: banner login",
            "banner login ^ Authorised access only. Activity is monitored. ^")
    return out


def redact(line: str) -> str:
    """Keep the evidence line but hide the stored hash or string."""
    return re.sub(r"\b(password|secret|key)( \d)? \S+", lambda m: f"{m.group(1)}{m.group(2) or ''} <redacted>", line)


def redact_snmp(line: str) -> str:
    parts = line.split()
    if len(parts) > 2:
        parts[2] = "<redacted>"
    return " ".join(parts)


def hostname(text: str, fallback: str) -> str:
    m = re.search(r"^hostname (\S+)", text, re.M)
    return m.group(1) if m else fallback


def collect_files(target: Path) -> list[Path]:
    if target.is_dir():
        return sorted(p for p in target.rglob("*") if p.is_file() and p.suffix.lower() in {".cfg", ".txt", ".conf"})
    return [target]


def to_markdown(results: dict[str, list[Finding]]) -> str:
    lines = ["# Cisco IOS configuration audit", "", "| Device | High | Medium | Low |", "| --- | --- | --- | --- |"]
    for dev, fs in results.items():
        count = {s: sum(f.severity == s for f in fs) for s in SEVERITY_ORDER}
        lines.append(f"| {dev} | {count['high']} | {count['medium']} | {count['low']} |")
    for dev, fs in results.items():
        lines += ["", f"## {dev}", ""]
        if not fs:
            lines.append("No findings.")
            continue
        lines += ["| Severity | Check | Finding | Evidence | Fix |", "| --- | --- | --- | --- | --- |"]
        for f in sorted(fs, key=lambda f: -SEVERITY_ORDER[f.severity]):
            lines.append(f"| {f.severity.upper()} | {f.check} | {f.title} | `{f.evidence}` | `{f.fix}` |")
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", type=Path, help="config file or folder of configs")
    ap.add_argument("--format", choices=["markdown", "json", "csv"], default="markdown")
    ap.add_argument("--output", type=Path, help="write the report to a file instead of stdout")
    ap.add_argument("--min-severity", choices=list(SEVERITY_ORDER), default="low")
    ap.add_argument("--fail-on", choices=list(SEVERITY_ORDER), help="exit 1 if a finding at this level or above exists")
    args = ap.parse_args()

    results: dict[str, list[Finding]] = {}
    for path in collect_files(args.target):
        text = path.read_text(errors="replace")
        if not looks_like_ios(text):
            print(f"[skip] {path}: does not look like an IOS configuration", file=sys.stderr)
            continue
        name = f"{hostname(text, path.stem)} ({path.name})"
        findings = [f for f in audit(Config(text), name)
                    if SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[args.min_severity]]
        results[name] = findings
    if not results:
        print("no IOS configurations found", file=sys.stderr)
        return 2

    all_findings = [f for fs in results.values() for f in fs]
    if args.format == "json":
        report = json.dumps([asdict(f) for f in all_findings], indent=2)
    elif args.format == "csv":
        import io
        buf = io.StringIO()
        w = csv.DictWriter(buf, fieldnames=list(Finding.__dataclass_fields__))
        w.writeheader()
        w.writerows(asdict(f) for f in all_findings)
        report = buf.getvalue()
    else:
        report = to_markdown(results)

    if args.output:
        args.output.write_text(report)
        print(f"{len(all_findings)} findings on {len(results)} device(s) written to {args.output}")
    else:
        print(report)

    if args.fail_on and any(SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[args.fail_on] for f in all_findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
