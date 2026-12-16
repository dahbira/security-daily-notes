# Indicators of Malicious Activity — Reading Behavior, Not Just Signatures

**Date:** 2026-12-17 · **Day 11** · **Domain 1: General Security Concepts → Threats, Vulnerabilities & Mitigations (SY0-701 wrap-up)**

> This is the last note in the threats/attacks block before we move into the **architecture** domain. Days 1–10 gave you the attack catalog (phishing, malware, network attacks, password attacks, supply chain, fileless/LotL). Today is about the *output* of all of them: what malicious activity actually looks like in your data when it lands in a SOC queue.

---

## 1. What it is

**Indicators of malicious activity** are the observable behaviors and artifacts that suggest an attack is underway or has already succeeded — beyond static indicators of compromise (IoCs) like hashes and IPs. SY0-701 groups them into buckets a Tier 1 analyst must recognize on sight:

- **Account indicators** — impossible travel logins, logons at odd hours, privilege escalation, lockouts in bursts, a disabled account suddenly authenticating, one account touching hosts it has never touched before.
- **Network indicators** — beaconing (regular-interval connections to one external host), spikes in egress traffic, DNS queries to newly registered or algorithmically generated domains, connections on non-standard ports, geographic anomalies.
- **Host/process indicators** — unsigned executables running from `%TEMP%` or `AppData`, Office apps spawning PowerShell, mass file renames (ransomware), unexpected service installations, shadow copy deletion (`vssadmin delete shadows`).
- **Data indicators** — large compressed archives appearing before exfiltration, sensitive files accessed outside business need, database dumps, unusual cloud storage sync volumes.

The key shift from Day 5's IoC note: IoCs are *known-bad artifacts*; indicators of malicious activity are *behavioral patterns* — they fire even when the attacker uses legitimate tools and fresh infrastructure (see Day 10, fileless/LotL).

## 2. Why a SOC analyst cares

Modern intrusions are mostly "low and slow" with living-off-the-land techniques — there is often **no malware signature to match**. Detection content in SIEMs (correlation rules, anomaly models, UEBA) is built on exactly these behavioral categories. As a Tier 1 analyst you will:

- Triage alerts that are *behavioral* by nature ("anomalous logon", "possible beaconing") and must confirm or dismiss them with evidence, not gut feel.
- Escalate based on **story coherence**: one odd event is noise; three correlated indicators (new account + off-hours logon + mass file access) is an incident.
- Write better escalations when you name the indicator category — Tier 2 can pivot immediately ("account anomaly on WS-114, see timeline below" beats "suspicious login, please check").

Recognizing these categories is also the difference between a 5-minute and a 45-minute triage.

## 3. Detection angle

**Beaconing detection (the classic):**
```
index=proxy OR index=firewall
| stats count, dc(_time span=1h) as hours_active by src_ip, dest_domain
| where count > 100 AND hours_active > 12
```
Long-lived, regular, low-volume connections to one domain from one host = investigate the process making them (check parent process on the endpoint via EDR/Wazuh).

**Impossible travel (account anomaly):**
- Correlate successful logons (`Event ID 4624` on Windows, cloud IdP sign-in logs) by user.
- Flag when two logons occur from geolocations that cannot be physically traversed in the elapsed time (e.g., Lagos → Frankfurt in 40 minutes), or from a country the org has no business in.
- Verify against VPN usage and travel before escalating — this rule false-positives on mobile networks and corporate VPN egress.

**Ransomware early warning (host indicator):**
- Watch for `vssadmin delete shadows`, `bcdedit` recovery tampering, or a burst of file *rename/write* events from a single process.
- In your Wazuh lab, Sysmon Event ID 11 (FileCreate) volume spikes per-process are a practical proxy — you'll wire this up after the Sysmon lab step.

**Practical triage habit:** for every behavioral alert, answer three questions before you touch anything else: *Which host? Which account? What is the parent process / first event in the chain?*

## 4. Mini quiz

**Q1.** A workstation makes an HTTPS connection to the same external domain every 300 seconds, ~2 KB each time, for 18 hours. What indicator category is this, and what is your first triage step?
<details><summary>Answer</summary>Network indicator — possible C2 beaconing. First step: identify the process on the endpoint generating the connections (EDR/Sysmon network-connection events, Event ID 3) and check its parent process and signer; then check the domain's age/reputation.</details>

**Q2.** User `a.bello` authenticates successfully from Lagos at 09:05 and from Amsterdam at 09:40 the same morning. Name the indicator and one legitimate explanation you must rule out.
<details><summary>Answer</summary>Account indicator — impossible travel. Legitimate explanations to rule out: corporate VPN egressing in Amsterdam, mobile carrier NAT, or the user actually traveling (check VPN logs and HR/travel records before declaring compromise).</details>

**Q3.** Why are behavioral indicators more resilient than hash-based IoCs against modern attackers?
<details><summary>Answer</summary>Attackers can trivially change file hashes, IPs, and domains (and increasingly use legitimate signed tools — LotL), but they cannot easily avoid *behaving* like an attacker: escalating privileges, beaconing, staging data, touching unusual hosts. Behavior is the stable signal; artifacts are disposable.</details>

---
*Next: Day 12 = Wazuh home SOC lab step 3 — Sysmon config on WIN-WS01 wired into the Wazuh manager.*
