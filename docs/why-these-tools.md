# Why these tools exist

This page explains the reasoning behind the repository: the blind spot it addresses, how an attacker on a
router or switch gets around the usual controls, and which tool catches what.

## Where the idea came from

As a network administrator I managed Cisco routers, switches and firewalls. Two things stayed with me:

- **Changes without a story.** A line appears in a configuration and nobody can say who added it, when, or why.
  Most of the time it is a forgotten change; the question is how you would know when it is not.
- **Backups are not monitoring.** Configurations were saved, but nobody compared them. A backup only helps
  if someone looks at what changed between two of them.

Moving to SOC work showed me the other side. Endpoints have EDR, servers send their logs, but network
devices are often a blind spot: no agent, logs not always collected, short retention. Meanwhile, public
advisories since 2023 describe attackers who live on routers for months, because that is where nobody is looking:

- The Cisco IOS XE web UI vulnerability (CVE-2023-20198) let attackers create accounts on exposed devices.
- The August 2025 joint advisory (AA25-239A) on PRC state-sponsored actors describes GRE/IPsec tunnels,
  traffic mirroring, embedded packet capture, Tcl scripts and TACACS+ redirection on compromised devices.
- Older cases such as SYNful Knock show that the operating system image itself can be patched.

So the question I wanted to answer with code was: **if an attacker controls one of my routers, how would I
find out, and how would I investigate it?**

## The controls an organisation usually relies on

| Control | What it gives you |
| --- | --- |
| Syslog to the SIEM | Login events, "configuration changed by X", interface and routing events |
| Command logging (`archive log config` + `notify syslog`) | Each configuration command, with the user |
| AAA with TACACS+ / RADIUS | Central authentication, and accounting of commands per user |
| Configuration backups | A copy of each config, usually nightly |
| Management ACLs, SSH only | Who can reach the device at all |

These are necessary. The problem is that they all live **on the device the attacker controls**, or depend on it.

## How an attacker gets around them

Each row is a known technique (ATT&CK Network Devices), and what still catches it.

| Control | How it is bypassed | What still catches it |
| --- | --- | --- |
| Syslog to the SIEM | Remove or change the `logging host`, lower the logging level, change the device clock so events land at the wrong time | **Drift:** `LOGGING-REMOVED`. **SIEM:** an alert when a device that usually logs goes silent. **Triage:** clock and logging state |
| Command logging | Remove `archive` / `log config` first, so the following commands are not recorded | **Drift:** `ARCHIVE-LOG-REMOVED` (the removal itself is visible in the next comparison) |
| Command logging | Do not type commands: run them from an EEM applet, a Tcl or Python script, Guest Shell, or SNMP write access | **Drift:** `EEM-APPLET`, `GUESTSHELL`, `SNMP-COMMUNITY`. **Triage:** EEM policies, scripts and hidden files in flash. **Audit:** SNMP RW communities |
| Command logging | Change the device through a web UI exploit instead of the CLI | **Audit / triage:** web management exposed (port 443/80). **Drift:** the resulting changes (new account) |
| AAA / TACACS+ accounting | Create a **local** account, which does not depend on the TACACS+ server | **Drift:** `NEW-LOCAL-USER`. **Triage:** account not in the approved list |
| AAA / TACACS+ accounting | Point the device to an attacker-controlled TACACS+ server, which also captures passwords | **Drift:** `AAA-SERVER-CHANGE` |
| Log buffer on the device | `clear logging`, often automated by an EEM applet | **Drift:** `CLEAR-LOGS`. **SIEM:** the logs already sent before the clear |
| Nightly backups | Make the change **only in running-config** (not saved): the backup of startup-config looks clean | **Triage:** running vs startup comparison. **Drift:** compare `show running-config`, not only startup |
| Nightly backups | Make a change between two checks, use it, then remove it | **SIEM** (real time) for logins and config events. **Drift** frequency can be increased |
| Management ACL | Add `permit any` to the management ACL, or remove `access-class` | **Drift:** `ACL-PERMIT-ANY`, `VTY-ACL-REMOVED`. **Audit:** VTY without ACL |
| Network monitoring | Send data out through a GRE/IPsec tunnel or a traffic mirror instead of normal traffic | **Drift:** `TUNNEL`, `TRAFFIC-MIRROR`, `PACKET-CAPTURE`. **Triage:** unknown tunnel peers, active captures |
| My own baselines | Edit the stored baseline so the malicious line looks approved | **Drift:** baseline SHA-256 in the manifest → `BASELINE-TAMPERED`. Keep baselines on a separate, access-controlled system |
| Everything based on `show` commands | Patch the operating system so `show` hides the attacker's changes | **Triage:** image hash vs the vendor's hash. Beyond that: vendor integrity tools and offline image analysis (see limits) |

## Defence in depth

```mermaid
flowchart TB
    subgraph Prevent
        A[config_audit.py<br/>remove weak settings:<br/>Telnet, SNMP public, no ACL, no AAA]
    end
    subgraph Detect
        S[SIEM: syslog, command logs,<br/>TACACS+ accounting<br/>real time]
        D[config_drift.py<br/>compare real config to approved baseline<br/>still works if logging is turned off]
    end
    subgraph Respond
        T[device_triage.py<br/>collect live state, find indicators,<br/>build the timeline]
        P[Playbook<br/>contain, rotate credentials,<br/>reinstall, new baseline]
    end
    A --> S
    A --> D
    S -->|alert| T
    D -->|events to SIEM| S
    D -->|HIGH change| T
    T --> P
    P -->|new approved baseline| D
```

The point is that no single layer is enough:

- The **SIEM** is fast, but it only sees what the device chooses to send.
- **Drift detection** does not depend on the attacker's cooperation: it reads the configuration directly,
  so turning off logging is itself detected.
- **Triage** looks at things that are neither logs nor configuration: live sessions, captures running now,
  files in flash, the image hash.
- The **audit** reduces the chance of all of this happening in the first place.

## Limits I am aware of

- **A compromised operating system can lie.** If the image is patched, `show` output may hide changes.
  The image hash check helps only if the hash is computed by a trustworthy process; the vendor's integrity
  procedures and offline analysis remain the reference.
- **Point in time.** Drift checks run on a schedule; an attacker who adds and removes a change between two
  runs is only visible in real-time logs.
- **The collector is a target.** The account used for collection should be read-only, separate, and its
  credentials protected; the baselines should be stored outside the devices they describe.
- **Cisco IOS / IOS-XE only** for now. ASA, NX-OS and FortiOS have other commands and other techniques.

## What I would build next

- Sigma and Splunk rules for the Cisco syslog messages used here (brute force, configuration outside change
  windows, logging disabled, device gone silent), each tested against sample logs
- FortiOS support, since FortiGate devices are among the most targeted edge devices
- A lab (GNS3 / CML) where each attacker technique in the table above is reproduced and detected end to end
