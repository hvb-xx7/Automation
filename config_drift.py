#!/usr/bin/env python3
"""Detect unauthorised or risky changes on Cisco IOS devices by comparing configs to an approved baseline.

  baseline  save the approved configuration of each device (the "golden" config) with SHA-256 hashes
  check     compare newly collected configurations to the baseline, classify every added or removed line
            against security rules mapped to MITRE ATT&CK, and report or export events for a SIEM

Typical loop
  1. python cisco_push_config.py collect --devices devices.txt --show "show running-config"
  2. python config_drift.py baseline evidence/            # once, after a reviewed change
  3. python config_drift.py check evidence/ --format jsonl --output drift.jsonl   # every collection
  4. a Splunk Universal Forwarder monitors drift.jsonl, or --fail-on high stops a pipeline

Author: Hichem Belguendouz
"""
import argparse
import difflib
import hashlib
import json
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from netsec_rules import classify, normalise, redact

SEVERITY_ORDER = {"high": 3, "medium": 2, "low": 1, "info": 0}


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def hostname_of(text: str, fallback: str) -> str:
    m = re.search(r"^hostname (\S+)", text, re.M)
    return m.group(1) if m else fallback


def config_files(target: Path) -> list[Path]:
    if target.is_dir():
        return sorted(p for p in target.rglob("*") if p.is_file() and p.suffix.lower() in {".cfg", ".txt", ".conf"})
    return [target]


def extract_running_config(text: str) -> str:
    """Accept a plain config, or an evidence file from cisco_push_config.py collect with several sections."""
    m = re.search(r"(?ms)^===== show run(?:ning-config)? @[^\n]*\n(.*?)(?=^===== |\Z)", text)
    return m.group(1) if m else text


def diff_configs(old_text: str, new_text: str) -> tuple[list[str], list[str]]:
    old, new = Counter(normalise(old_text)), Counter(normalise(new_text))
    added = [l for l in normalise(new_text) if (new - old)[l] > 0]
    removed = [l for l in normalise(old_text) if (old - new)[l] > 0]
    # keep order but each line once per extra occurrence
    return list(dict.fromkeys(added)), list(dict.fromkeys(removed))


def events_for(device: str, added: list[str], removed: list[str], meta: dict) -> list[dict]:
    events = []
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    for change, lines in (("added", added), ("removed", removed)):
        for line in lines:
            rules = classify(line, change)
            if not rules:
                events.append(dict(meta, _time=now, event_type="network_config_drift", device=device,
                                   rule_id="CHANGE-OTHER", severity="info", title="Configuration line changed",
                                   attack_technique="", change=change, line=redact(line)))
            for r in rules:
                events.append(dict(meta, _time=now, event_type="network_config_drift", device=device,
                                   rule_id=r.rule_id, severity=r.severity, title=r.title,
                                   attack_technique=r.attack, change=change, line=redact(line)))
    return events


def cmd_baseline(args) -> int:
    args.store.mkdir(parents=True, exist_ok=True)
    manifest_path = args.store / "manifest.json"
    manifest = json.loads(manifest_path.read_text()) if manifest_path.exists() else {}
    for f in config_files(args.target):
        text = extract_running_config(f.read_text(errors="replace"))
        device = hostname_of(text, f.stem)
        dest = args.store / f"{device}.cfg"
        if dest.exists() and not args.force:
            print(f"[keep] {device}: baseline already exists (use --force after an approved change)")
            continue
        dest.write_text(text)
        manifest[device] = {"file": dest.name, "sha256": sha256(dest), "source": str(f),
                            "approved_by": args.approved_by, "ticket": args.ticket,
                            "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds")}
        print(f"[saved] {device}: {dest}")
    manifest_path.write_text(json.dumps(manifest, indent=2))
    return 0


def cmd_check(args) -> int:
    manifest_path = args.store / "manifest.json"
    if not manifest_path.exists():
        print(f"no baseline in {args.store}: run 'baseline' first", file=sys.stderr)
        return 2
    manifest = json.loads(manifest_path.read_text())
    all_events, diffs = [], []
    for f in config_files(args.target):
        text = extract_running_config(f.read_text(errors="replace"))
        device = hostname_of(text, f.stem)
        entry = manifest.get(device)
        if not entry:
            all_events.append({"_time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                               "event_type": "network_config_drift", "device": device, "rule_id": "NO-BASELINE",
                               "severity": "medium", "title": "Device has no approved baseline", "attack_technique": "",
                               "change": "", "line": "", "source_file": str(f)})
            continue
        base_file = args.store / entry["file"]
        if sha256(base_file) != entry["sha256"]:
            all_events.append({"_time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                               "event_type": "network_config_drift", "device": device, "rule_id": "BASELINE-TAMPERED",
                               "severity": "high", "title": "Baseline file does not match its recorded hash",
                               "attack_technique": "T1070", "change": "", "line": str(base_file), "source_file": str(f)})
            continue
        base_text = base_file.read_text()
        added, removed = diff_configs(base_text, text)
        meta = {"source_file": str(f), "baseline_sha256": entry["sha256"], "current_sha256": sha256(f)}
        all_events += events_for(device, added, removed, meta)
        if args.show_diff and (added or removed):
            diffs.append((device, "".join(difflib.unified_diff(
                base_text.splitlines(True), text.splitlines(True), f"baseline/{device}", f"current/{device}"))))

    shown = [e for e in all_events if SEVERITY_ORDER[e["severity"]] >= SEVERITY_ORDER[args.min_severity]]
    if args.format == "jsonl":
        report = "".join(json.dumps(e) + "\n" for e in shown)
    elif args.format == "json":
        report = json.dumps(shown, indent=2)
    else:
        report = to_markdown(shown, diffs)

    if args.output:
        mode = "a" if args.format == "jsonl" else "w"
        with open(args.output, mode) as fh:
            fh.write(report)
        print(f"{len(shown)} events written to {args.output}")
    else:
        print(report, end="")

    if args.fail_on and any(SEVERITY_ORDER[e["severity"]] >= SEVERITY_ORDER[args.fail_on] for e in all_events):
        return 1
    return 0


def to_markdown(events: list[dict], diffs: list[tuple[str, str]]) -> str:
    lines = ["# Configuration drift report", ""]
    if not events:
        return "\n".join(lines + ["No drift from the approved baselines.", ""])
    lines += ["| Device | Severity | Rule | Change | ATT&CK | Line |", "| --- | --- | --- | --- | --- | --- |"]
    for e in sorted(events, key=lambda e: (e["device"], -SEVERITY_ORDER[e["severity"]])):
        lines.append(f"| {e['device']} | {e['severity'].upper()} | {e['rule_id']} | {e['change']} | "
                     f"{e['attack_technique']} | `{e['line']}` |")
    for device, d in diffs:
        lines += ["", f"## Diff: {device}", "", "```diff", d.rstrip(), "```"]
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("baseline", help="save approved configurations")
    b.add_argument("target", type=Path)
    b.add_argument("--store", type=Path, default=Path("baselines"))
    b.add_argument("--force", action="store_true", help="replace an existing baseline")
    b.add_argument("--approved-by", default="", help="who approved this configuration")
    b.add_argument("--ticket", default="", help="change ticket reference")
    c = sub.add_parser("check", help="compare configurations to the baseline")
    c.add_argument("target", type=Path)
    c.add_argument("--store", type=Path, default=Path("baselines"))
    c.add_argument("--format", choices=["markdown", "json", "jsonl"], default="markdown")
    c.add_argument("--output", type=Path, help="write to a file (jsonl appends, for a SIEM forwarder)")
    c.add_argument("--min-severity", choices=list(SEVERITY_ORDER), default="info")
    c.add_argument("--fail-on", choices=["high", "medium", "low"])
    c.add_argument("--show-diff", action="store_true", help="append a unified diff per device (markdown)")
    args = ap.parse_args()
    return cmd_baseline(args) if args.cmd == "baseline" else cmd_check(args)


if __name__ == "__main__":
    sys.exit(main())
