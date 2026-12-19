"""Tests for device_triage analyze mode. Run from the repository root: python -m pytest -q"""
import ipaddress
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import device_triage as dt  # noqa: E402

SAMPLE = ROOT / "examples/triage/EDGE-RTR01_20261219T021500Z"
MGMT = [ipaddress.ip_network("192.0.2.0/24")]
GOOD_HASH = "5f2a9c41d0e7b8836a1c4f0e92d7b3aa"


def checks(folder, users=frozenset({"netadmin"}), peers=frozenset(), known_hash=GOOD_HASH):
    findings, _ = dt.analyze(folder, MGMT, set(users), set(peers), known_hash)
    return findings


def test_compromised_sample_indicators():
    ids = {f.check for f in checks(SAMPLE)}
    for c in ["UNKNOWN-ACCOUNT", "SESSION-OUTSIDE-MGMT", "RUNNING-NE-STARTUP", "UNSAVED-TUNNEL",
              "UNKNOWN-TUNNEL-PEER", "PACKET-CAPTURE-ACTIVE", "EEM-POLICY", "RISKY-COMMAND",
              "LOGIN-FAILURES", "BRUTE-FORCE-SUCCESS", "OPEN-PORT", "SUSPICIOUS-FILE"]:
        assert c in ids, c
    assert "IMAGE-HASH-MISMATCH" not in ids and "COLLECTION-INTEGRITY" not in ids


def test_known_peer_is_not_flagged():
    ids = {f.check for f in checks(SAMPLE, peers={"203.0.113.66"})}
    assert "UNKNOWN-TUNNEL-PEER" not in ids


def test_image_hash_mismatch():
    ids = {f.check for f in checks(SAMPLE, known_hash="0" * 32)}
    assert "IMAGE-HASH-MISMATCH" in ids


def test_modified_evidence_is_detected(tmp_path):
    copy = tmp_path / SAMPLE.name
    shutil.copytree(SAMPLE, copy)
    log = copy / "20_logging.txt"
    log.write_text(log.read_text().replace("198.51.100.23", "192.0.2.99"))
    ids = {f.check for f in checks(copy)}
    assert "COLLECTION-INTEGRITY" in ids


def test_clean_device(tmp_path):
    copy = tmp_path / "CLEAN_20261219T000000Z"
    copy.mkdir()
    startup = (SAMPLE / "18_startup_config.txt").read_text().replace(
        "username admin privilege 15 password 7 0822455D0A16\n", "")
    (copy / "17_running_config.txt").write_text(startup)
    (copy / "18_startup_config.txt").write_text(startup)
    (copy / "04_users.txt").write_text("*866 vty 0     netadmin   idle  00:00:00 192.0.2.25\n")
    findings = checks(copy)
    assert [f.check for f in findings] == ["COLLECTION-INTEGRITY"]   # only: no manifest in this hand-made folder
    assert findings[0].severity == "medium"


def test_timeline_has_logs_then_history():
    _, timeline = dt.analyze(SAMPLE, MGMT, {"netadmin"}, set(), GOOD_HASH)
    assert timeline[0].startswith("-- device log")
    assert any("command history" in t for t in timeline)
    assert not any("FakeHashOnlyForTesting" in t for t in timeline)
