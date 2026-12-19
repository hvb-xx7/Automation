"""Security-relevant Cisco IOS configuration changes, mapped to MITRE ATT&CK (Network Devices platform).

Shared by config_drift.py (baseline vs new config) and device_triage.py (running vs startup config).
Each rule says which direction of change matters: a line 'added', a line 'removed', or 'any'.
ATT&CK IDs checked against the Enterprise Network Devices matrix, December 2026.
"""
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    rule_id: str
    pattern: str          # regex on the normalised config line
    direction: str        # added | removed | any
    severity: str         # high | medium | low
    title: str
    attack: str           # ATT&CK technique ID, or "" when none fits


RULES = [
    # accounts and authentication
    Rule("NEW-LOCAL-USER", r"^username \S+", "added", "high", "Local account created or changed", "T1136.001"),
    Rule("USER-REMOVED", r"^username \S+", "removed", "medium", "Local account removed or changed", "T1098"),
    Rule("SSH-PUBKEY", r"^(ip ssh pubkey-chain|key-hash|key-string)", "added", "high", "SSH public key added for login", "T1098.004"),
    Rule("ENABLE-CHANGED", r"^enable (secret|password|algorithm-type)", "any", "high", "Enable secret changed", "T1098"),
    Rule("AAA-REMOVED", r"^aaa (new-model|authentication|authorization|accounting)", "removed", "high", "AAA configuration removed (local or no authentication)", "T1556"),
    Rule("AAA-SERVER-CHANGE", r"^(tacacs server|tacacs-server host|radius server|radius-server host|address ipv4 )", "any", "high", "TACACS+/RADIUS server changed (authentication could be redirected)", "T1556"),
    # defence impairment and indicator removal
    Rule("LOGGING-REMOVED", r"^logging (host |trap|buffered|\d+\.\d+\.\d+\.\d+)", "removed", "high", "Logging destination or level removed", "T1685"),
    Rule("LOGGING-DISABLED", r"^no logging", "added", "high", "Logging disabled", "T1685"),
    Rule("ARCHIVE-LOG-REMOVED", r"^(archive|log config|logging enable)", "removed", "high", "Command history logging (archive log config) removed", "T1690"),
    Rule("ACL-PERMIT-ANY", r"^(\d+ )?permit (ip|tcp|udp) any any|^(\d+ )?permit any\b|^access-list \d+ permit (ip )?any", "added", "high", "Permissive ACL entry added", "T1686.002"),
    Rule("ACL-REMOVED", r"^(ip )?access-(list|group|class)", "removed", "medium", "ACL or ACL binding removed", "T1686.002"),
    # collection and exfiltration
    Rule("SNMP-COMMUNITY", r"^snmp-server (community|user|host)", "added", "high", "SNMP community, user or trap host added", "T1602.001"),
    Rule("PACKET-CAPTURE", r"^(monitor capture|ip traffic-export|ip packet-capture)", "added", "high", "Packet capture or traffic export configured", "T1040"),
    Rule("TRAFFIC-MIRROR", r"^monitor session \d+ (destination|type erspan)|^erspan|^remote-span", "added", "high", "Traffic mirroring (SPAN/RSPAN/ERSPAN) configured", "T1020.001"),
    # command and control, boundary bridging
    Rule("TUNNEL", r"^(interface Tunnel|tunnel (destination|source|mode))", "added", "high", "Tunnel interface or endpoint added", "T1090"),
    Rule("CRYPTO-PEER", r"^(crypto (map|isakmp key|ikev2 keyring)|set peer|peer \S+)", "added", "medium", "VPN peer or key added", "T1090"),
    Rule("NAT-CHANGE", r"^ip nat ", "any", "medium", "NAT rule changed", "T1599.001"),
    Rule("ROUTE-CHANGE", r"^ip route ", "any", "medium", "Static route changed", ""),
    # persistence and execution
    Rule("EEM-APPLET", r"^(event manager (applet|policy|directory)|action \S+ cli command)", "added", "high", "EEM applet or policy added (scheduled or event-driven commands)", "T1053"),
    Rule("CLEAR-LOGS", r"clear (logging|archive|counters)|delete .*(syslog|log)", "added", "high", "Automated clearing of logs or history", "T1070"),
    Rule("GUESTSHELL", r"^(iox|app-hosting|guestshell)", "added", "high", "Guest Shell / app hosting enabled (Linux container on the device)", "T1059"),
    Rule("KRON", r"^kron ", "added", "medium", "Kron scheduled command added", "T1053"),
    Rule("BOOT-CHANGE", r"^boot (system|bootstrap)", "any", "high", "Boot image changed", "T1601"),
    Rule("TFTP-BOOT", r"^boot system tftp", "added", "high", "Device boots from a TFTP image", "T1542.005"),
    # exposure of management services
    Rule("HTTP-SERVER", r"^ip http (server|secure-server)", "added", "medium", "Web management server enabled", "T1190"),
    Rule("TELNET", r"^transport input .*\b(telnet|all)\b", "added", "medium", "Telnet allowed on management lines", ""),
    Rule("VTY-ACL-REMOVED", r"^access-class ", "removed", "medium", "Management access restriction removed", "T1686.002"),
]

# lines that change on every collection and must be ignored
NOISE = [
    r"^Building configuration",
    r"^Current configuration\s*:",
    r"^! (Last configuration change|NVRAM config last updated|No configuration change since)",
    r"^ntp clock-period",
    r"^!$",
    r"^end$",
]


SEP = " :: "


def normalise(text: str) -> list[str]:
    """One string per config statement, with its parent for indented lines.

    'interface Tunnel9' stays as is; its child ' tunnel destination 203.0.113.66' becomes
    'interface Tunnel9 :: tunnel destination 203.0.113.66', so the same child line under two
    different parents is never confused in a diff.
    """
    out, parent = [], ""
    for raw in text.splitlines():
        if not raw.strip():
            continue
        line = raw.strip()
        if any(re.match(n, line) for n in NOISE) or line.startswith("!"):
            continue
        if raw[0] in " \t" and parent:
            out.append(f"{parent}{SEP}{line}")
        else:
            parent = line
            out.append(line)
    return out


def statement(entry: str) -> str:
    """The statement itself, without its parent context."""
    return entry.split(SEP)[-1]


def classify(entry: str, direction: str) -> list[Rule]:
    line = statement(entry)
    return [r for r in RULES if r.direction in (direction, "any") and re.search(r.pattern, line)]


def redact(line: str) -> str:
    """Hide password hashes, keys and SNMP community strings in evidence lines."""
    line = re.sub(r"\b(secret|password|key)( \d)? \S+", lambda m: f"{m.group(1)}{m.group(2) or ''} <redacted>", line)
    return re.sub(r"^(snmp-server community) \S+", r"\1 <redacted>", line)
