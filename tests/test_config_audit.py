"""Tests for config_audit. Run from the repository root: python -m pytest -q"""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import config_audit as ca  # noqa: E402

WEAK = (ROOT / "examples/configs/branch-sw01-weak.cfg").read_text()
HARDENED = (ROOT / "examples/configs/core-rtr01-hardened.cfg").read_text()


def checks(text):
    return {f.check for f in ca.audit(ca.Config(text), "t")}


def test_hardened_config_is_clean():
    assert checks(HARDENED) == set()


def test_weak_config_high_findings():
    found = checks(WEAK)
    for c in ["VTY-TELNET", "VTY-TRANSPORT", "VTY-NOLOGIN", "ENABLE-PASSWORD", "USER-PASSWORD", "SNMP-DEFAULT", "SNMP-RW"]:
        assert c in found, c


def test_secrets_are_redacted_in_evidence():
    for f in ca.audit(ca.Config(WEAK), "t"):
        assert "0822455D0A16" not in f.evidence
        if f.check in {"SNMP-ACL", "SNMP-RW", "SNMP-V2C"}:
            assert "netops" not in f.evidence


def test_snmp_with_acl_not_flagged():
    cfg = HARDENED.replace("logging host", "snmp-server community s3cr3t RO MGMT-ONLY\nlogging host")
    assert "SNMP-ACL" not in checks(cfg) and "SNMP-V2C" in checks(cfg)


def test_ssh_only_vty_without_acl():
    cfg = HARDENED.replace(" access-class MGMT-ONLY in\n", "")
    assert checks(cfg) == {"VTY-ACL"}


def test_non_ios_file_is_skipped(tmp_path):
    (tmp_path / "notes.txt").write_text("just some notes")
    r = subprocess.run([sys.executable, str(ROOT / "config_audit.py"), str(tmp_path)], capture_output=True, text=True)
    assert r.returncode == 2 and "skip" in r.stderr


def test_fail_on_high_exit_code():
    r = subprocess.run([sys.executable, str(ROOT / "config_audit.py"), str(ROOT / "examples/configs"),
                        "--fail-on", "high", "--format", "json"], capture_output=True, text=True)
    assert r.returncode == 1 and '"severity": "high"' in r.stdout


def test_csv_output(tmp_path):
    out = tmp_path / "audit.csv"
    subprocess.run([sys.executable, str(ROOT / "config_audit.py"), str(ROOT / "examples/configs"),
                    "--format", "csv", "--output", str(out)], check=True, capture_output=True)
    assert out.read_text().splitlines()[0] == "file,check,severity,title,evidence,fix"
