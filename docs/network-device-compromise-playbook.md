# Playbook: suspected compromise of a router or switch

Use when an alert, a drift event or threat intelligence suggests that a Cisco IOS / IOS-XE device
may be under an attacker's control.

## 1. Triggers

- `config_drift.py` reports a HIGH event (new account, tunnel, packet capture, EEM applet, logging removed, TACACS+ change)
- Syslog alerts: many `%SEC_LOGIN-4-LOGIN_FAILED`, `%SEC_LOGIN-5-LOGIN_SUCCESS` from outside the management network, `%SYS-5-CONFIG_I` outside a change window
- A vendor or government advisory for the running version, or threat intel naming your public IP ranges
- NetFlow / firewall: the device talking to unknown external addresses (GRE protocol 47, IPsec, FTP/TFTP exports)

## 2. Before touching the device

- Do **not** reload it: running-config, sessions, captures and some implants exist only in memory.
- Do **not** run `write memory`: it overwrites the startup-config, which is evidence of the last saved state.
- Open a case, note the UTC time, and agree with the network team who may log in, from where.
- Use an account and a jump host inside the management network, so your own activity is easy to separate.

## 3. Collect (read-only, in order of volatility)

```bash
python device_triage.py collect --host <device-ip> --out cases/<case-id>/
```

- Record the SHA-256 of `manifest.csv` printed at the end on the custody form.
- Pull syslog, TACACS+ accounting, NetFlow and firewall logs for the device from the SIEM for the same period.
- If the platform supports it and the vendor advises it, take the vendor's recommended integrity checks
  (image hash, signed-image verification) before any change.

## 4. Analyse (offline)

```bash
python device_triage.py analyze cases/<case-id>/<HOST>_<UTC> \
    --mgmt-net 192.0.2.0/24 --allow-users netadmin,netops \
    --known-peers <approved tunnel peers> --known-hash <vendor hash> --output triage.md
python config_drift.py check cases/<case-id>/<HOST>_<UTC>/17_running_config.txt --show-diff
```

Answer, with the artefact that proves each answer:

| Question | Where to look |
| --- | --- |
| How did they get in? | Failed then successful logins from one source in `show logging`; exposed services in open ports; version vs advisories |
| Which accounts did they use or create? | `username` lines, command history, TACACS+ accounting |
| What did they change? | Running vs startup, drift against the baseline, command history |
| How do they keep access? | New accounts, SSH keys, EEM applets, Tcl/Python files in flash, boot image changes |
| What did they collect or send out? | Packet captures, SPAN/ERSPAN, tunnels, SNMP communities, TACACS+ server changes |
| Is the operating system itself modified? | Image hash vs the vendor's published hash, unexpected image files |

## 5. Contain and recover

- Block the attacker's source addresses and tunnel peers upstream (firewall), before changing the device.
- Remove the attacker's accounts, keys, applets, captures, tunnels and files; restore logging and AAA.
- Rotate every credential the device held (local users, enable secret, SNMP, TACACS+/RADIUS keys, VPN pre-shared keys).
- If the image hash does not match, or the vendor advisory says so, reinstall a verified image rather than cleaning.
- Patch to a fixed release, then save, and take a new approved baseline:
  `python config_drift.py baseline <collection> --force --ticket <change-id>`.

## 6. Lessons learned

- Which control would have stopped it (management ACL, no exposed web UI, AAA with MFA, patched version)?
- Which detection fired first, and how long after the intrusion? Add or tune rules in `netsec_rules.py`.
- Run `config_audit.py` on all devices to find the same weakness elsewhere.

## References

- CISA, NSA, FBI and partners, joint advisory AA25-239A on PRC state-sponsored actors compromising network devices (27 August 2025)
- MITRE ATT&CK Enterprise, Network Devices platform
