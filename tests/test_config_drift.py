"""Tests for config_drift. Run from the repository root: python -m pytest -q"""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import config_drift as cd  # noqa: E402

BASE = ROOT / "examples/drift/core-rtr01-baseline.cfg"
LATER = ROOT / "examples/drift/core-rtr01-2026-12-19.txt"


def run(*args):
    return subprocess.run([sys.executable, str(ROOT / "config_drift.py"), *map(str, args)], capture_output=True, text=True)


def baseline(tmp_path):
    store = tmp_path / "baselines"
    assert run("baseline", BASE, "--store", store, "--ticket", "CHG-1").returncode == 0
    return store


def events(tmp_path, target, store):
    r = run("check", target, "--store", store, "--format", "json")
    return r, json.loads(r.stdout or "[]")


def test_detects_attacker_changes(tmp_path):
    store = baseline(tmp_path)
    r, ev = events(tmp_path, LATER, store)
    ids = {e["rule_id"] for e in ev}
    for rule in ["NEW-LOCAL-USER", "ACL-PERMIT-ANY", "SNMP-COMMUNITY", "TUNNEL", "PACKET-CAPTURE",
                 "EEM-APPLET", "CLEAR-LOGS", "LOGGING-REMOVED"]:
        assert rule in ids, rule
    assert {e["attack_technique"] for e in ev if e["rule_id"] == "LOGGING-REMOVED"} == {"T1685"}


def test_identical_config_has_no_drift(tmp_path):
    store = baseline(tmp_path)
    same = tmp_path / "same.cfg"
    same.write_text("Building configuration...\n\nCurrent configuration : 999 bytes\n"
                    "! Last configuration change at 01:00:00 UTC\n" + BASE.read_text())
    _, ev = events(tmp_path, same, store)
    assert ev == []


def test_secrets_redacted(tmp_path):
    store = baseline(tmp_path)
    _, ev = events(tmp_path, LATER, store)
    text = json.dumps(ev)
    assert "FakeHashOnlyForTesting" not in text and "n0c-ro" not in text


def test_tampered_baseline(tmp_path):
    store = baseline(tmp_path)
    (store / "CORE-RTR01.cfg").write_text(BASE.read_text() + "username backdoor privilege 15 secret x\n")
    _, ev = events(tmp_path, LATER, store)
    assert [e["rule_id"] for e in ev] == ["BASELINE-TAMPERED"]


def test_unknown_device(tmp_path):
    store = baseline(tmp_path)
    other = tmp_path / "other.cfg"
    other.write_text("hostname NEW-SW99\ninterface Vlan1\n")
    _, ev = events(tmp_path, other, store)
    assert ev[0]["rule_id"] == "NO-BASELINE"


def test_fail_on_and_jsonl(tmp_path):
    store = baseline(tmp_path)
    out = tmp_path / "drift.jsonl"
    r = run("check", LATER, "--store", store, "--format", "jsonl", "--output", out, "--fail-on", "high")
    assert r.returncode == 1
    lines = out.read_text().splitlines()
    assert lines and all(json.loads(l)["event_type"] == "network_config_drift" for l in lines)


def test_baseline_not_overwritten_without_force(tmp_path):
    store = baseline(tmp_path)
    r = run("baseline", LATER, "--store", store)
    assert "[keep]" in r.stdout
