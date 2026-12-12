# Indicators of Malicious Activity — Reading the Evidence (SY0-701 Domain 1.4)

**Date:** 2026-12-13
**Domain:** General Security Concepts / Threats, Vulnerabilities & Mitigations
**Audience note:** Written for a Tier-1 SOC analyst candidate. Study it, then try to answer the quiz from memory before scrolling to the answers.

---

## What it is

An **indicator of malicious activity** is any observable artifact — a file hash, an IP address, a domain, a registry key, a process name, a login pattern — that suggests an attack is underway or has already happened. When these artifacts are tied to a known threat and shared, they are called **Indicators of Compromise (IoCs)**.

The exam (and real SOC work) groups indicators into families:

| Family | Examples | Where you see them |
|---|---|---|
| **Network** | Suspicious IPs/domains, beaconing (regular-interval connections), unusual ports/protocols, DNS tunneling, large outbound transfers | Firewall, proxy, DNS, NetFlow, IDS logs |
| **Host / endpoint** | Unknown processes, unsigned executables in user directories, new services, registry Run-key persistence, disabled AV/EDR, unexpected scheduled tasks | Sysmon, Windows Event Logs, EDR telemetry |
| **Identity / account** | Logins at odd hours, impossible travel (Lagos → London in 20 minutes), brute-force bursts (Event ID 4625), privilege escalation (4672), new account creation (4720) | Domain controllers, Entra ID / Okta, VPN logs |
| **Email / web** | Lookalike domains, mismatched sender/display name, malicious attachments and links, failed SPF/DKIM | Email gateway, secure web gateway |
| **Application** | SQL injection patterns in web logs, abnormal API calls, webshells (`cmd.aspx`) | WAF, application logs |

One indicator alone is rarely proof. SOC work is **correlation**: an alert becomes an incident when several weak signals point the same way.

## Why a SOC analyst cares

Tier-1 triage *is* indicator analysis. Your daily loop:

1. **Alert fires** → identify which indicators it contains (source IP, hash, user, host).
2. **Enrich** → look each one up (VirusTotal, AbuseIPDB, internal asset inventory). A hash with 0/70 detections that was signed yesterday is very different from one flagged by 45 engines.
3. **Pivot** → search the SIEM for the same indicator across *other* hosts and logs. One malicious domain hit on one workstation is noise; the same domain hit from 12 workstations in 10 minutes is a campaign.
4. **Decide & document** → false positive (say *why*, so the rule can be tuned) or true positive (escalate with the evidence attached).

Strong analysts also understand the **Pyramid of Pain**: hashes are trivial for attackers to change, IPs are easy, domains are simple, network/host artifacts are annoying, and TTPs (behavior) are painful. Detection built on behavior (e.g., "Office spawns PowerShell") survives longer than detection built on hashes.

## Detection angle — a worked mini-investigation

**Scenario:** Your SIEM flags `WIN-WS01 (192.168.1.114)` for "Outbound connection to known-bad IP."

A solid first-pass playbook:

```
1. Identify the process that made the connection
   → Sysmon Event ID 3 (network connection) filtered by DestinationIp
2. Get the process's parent chain and command line
   → Sysmon Event ID 1 (process creation): Image, ParentImage, CommandLine
3. Check the user context and logon type
   → Security log 4624 (LogonType 3 = network, 10 = RDP)
4. Pivot on the hash and domain across the fleet for the last 7 days
   → count by host; a count > 1 widens the scope
5. Check for persistence on the host
   → Sysmon 12/13/14 (registry), 7045 (new service installed)
```

**What good looks like:** a triage note that reads like a timeline — *"09:14 user opened invoice.xlsm → 09:14 excel.exe spawned powershell.exe (encoded command) → 09:15 PowerShell connected to 203.0.113.44:443 → no other hosts affected → recommend isolate + escalate to L2."*

**False-positive hygiene:** before declaring benign, check the indicator against the host's *role*. PowerShell spawning from Word is never normal on a workstation; an unsigned admin tool might be normal on a jump box but not on a receptionist's PC.

## Mini quiz

**Q1.** Rank these IoC types from easiest to hardest for an attacker to change: TTPs, IP addresses, file hashes, domain names.

**Q2.** A workstation shows 4,000 failed logons (Event ID 4625) in 5 minutes against a single local account, followed by one success (4624). What attack does this pattern indicate, and what should your first two actions be?

**Q3.** Why is detection based on behavior (e.g., "winword.exe spawning powershell.exe") generally more durable than detection based on a file hash?

<details>
<summary>Answers</summary>

1. **File hashes → IP addresses → domain names → TTPs.** Recompiling malware changes the hash instantly; rotating infrastructure costs more; changing tactics, techniques, and procedures forces the attacker to rebuild their whole playbook. (This is the Pyramid of Pain.)

2. **A brute-force (password-guessing) attack.** First actions: (a) verify whether the source is internal or external and isolate/block the source host or IP, and (b) confirm the account used, reset/lock it if the success was unauthorized, then check for post-logon activity (new services, persistence) before closing or escalating.

3. **Hashes are volatile** — an attacker recompiles or repacks the file and every hash-based rule dies silently. **Behavior describes how the attack works**, not what one sample looks like, so a behavioral rule keeps firing even when the attacker changes tools, filenames, or infrastructure. Trade-off: behavioral rules need tuning against legitimate admin activity to control false positives.

</details>

---

*Next in the rotation: lab day — Wazuh home SOC lab, step 3 (Sysmon configuration on WIN-WS01).*
