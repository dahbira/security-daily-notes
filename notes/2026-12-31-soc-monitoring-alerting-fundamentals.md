# Day 22 — SOC Monitoring & Alerting Fundamentals

**Domain:** Security Operations (SY0-701 Domain 4) — kickoff
**Series:** Security+ SY0-701 daily blue-team notes
**Date:** 2026-12-31

---

## What it is

Security monitoring is the continuous collection, centralization, and analysis of telemetry — logs and events — from across an environment, so that suspicious activity becomes a human-reviewable **alert**. The pipeline looks like this:

1. **Log sources generate events** — Windows Event Logs (Security, System), Sysmon, Linux `auth.log`/`auditd`, firewalls, IDS/IPS, EDR, DNS resolvers, proxies, cloud control planes (e.g., AWS CloudTrail), identity providers.
2. **Forwarders/agents ship events** to a central platform — a **SIEM** (Splunk, Microsoft Sentinel, Wazuh, Elastic, QRadar) that normalizes and indexes them.
3. **Detection content turns events into alerts** — correlation rules, thresholds, and use cases (e.g., "≥5 failed logons (Event ID 4625) from one source IP against one account in 5 minutes → brute-force alert").
4. **The alert lifecycle runs** — alert fires → Tier 1 triage → escalate or close → resolution → **feedback into tuning** so the next iteration is cleaner.

Two terms you'll use daily:

- **False positive (FP):** the alert fired, but the activity is benign. FPs waste analyst time and cause *alert fatigue*.
- **False negative (FN):** real malicious activity that produced **no** alert. FNs are the dangerous ones — breaches live in blind spots.

A good detection program accepts some FP noise to avoid FNs, then tunes relentlessly.

## Why a SOC analyst cares

As a Tier 1 analyst, the alert queue **is** your job. Understanding *why* a rule fired lets you:

- Close false positives **fast and defensibly** (document the benign evidence, don't just click "close").
- Spot the alerts that look quiet but matter — a single 4625 followed by a 4624 from an unusual host is more interesting than 500 failures from a scanner you already know.
- Feed tuning back to the detection engineers: "rule X fires on our vulnerability scanner every night — can we suppress that source?" — that loop is how SOC maturity actually improves.

SOC performance is measured with metrics like **MTTD** (mean time to detect), **MTTR** (mean time to respond/contain), and **dwell time** (how long an attacker sits undetected). Your triage speed and escalation quality move all three.

## Detection angle

Think of every alert as a **hypothesis**: "this pattern might be malicious — go disprove it." Triage is structured disproof:

| Step | Question | Example |
|---|---|---|
| 1. Context | What is the source/asset? Is it a server, a scanner, a user laptop? | Failed logons from the internal Nessus scanner = expected. From a random workstation at 03:00 = investigate. |
| 2. Corroborate | What else happened around it? | 4625 burst (failed logons) → 4624 (success) → 4688 (process creation, `powershell.exe -enc …`) = probable compromise chain. |
| 3. Scope | One host or many? | Same alert on 30 hosts in an hour suggests worm-like spread or a misconfigured GPO — very different responses. |
| 4. Decide | TP, FP, or escalate? | Document evidence either way; escalate with a timeline, not a screenshot dump. |

**Alert quality math** (worth memorizing): a rule that fires 1,000 times a day with 2 true positives is 99.8% noise — analysts will start ignoring it, and real incidents drown. Tuning levers:

- **Thresholding** — fire only after N events in T minutes.
- **Suppression / allowlisting** — exclude known-benign sources (scanners, service accounts) *carefully* — attackers love living inside your allowlists.
- **Enrichment** — auto-attach asset owner, criticality, and geo to the alert so triage starts with context.
- **Aggregation** — one incident ticket per campaign, not 500 identical alerts.

**Wazuh tie-in (your lab):** Wazuh ships with thousands of built-in rules, each with a severity level (0–15ish; level ≥12 typically = alert-worthy). Out of the box it already maps Windows failed logons, Sysmon process creation, and Linux auth events to rules. In the lab step on **day 24** you'll write your *first custom alerting rule* — this note is the theory that step puts into practice.

## Key terms

| Term | One-liner |
|---|---|
| SIEM | Central platform that aggregates, normalizes, correlates, and alerts on logs |
| Alert fatigue | Analysts desensitized by high FP volume; real alerts get missed |
| Tuning | Iteratively adjusting rules to cut FPs without creating FNs |
| MTTD / MTTR | Mean time to detect / respond — core SOC health metrics |
| Dwell time | Time an attacker is present before detection |
| Event IDs 4624 / 4625 / 4688 | Windows: logon success / logon failure / process creation |

## Mini quiz

1. **Which is worse for a SOC — a false positive or a false negative — and why?**
   *Answer:* A false negative. FPs cost analyst time; FNs mean a real intrusion generated no alert at all, so nobody is even looking. Detection programs tune FPs down precisely so FNs stay near zero without drowning the queue.

2. **A correlation rule fires ~500 times per day and ~98% of firings are benign. Name two tuning actions you'd recommend.**
   *Answer:* Any two of: raise the rule's threshold/time window; suppress or allowlist a verified-benign source (e.g., the vuln scanner); add enrichment so the remaining alerts carry context; aggregate repeated firings into a single incident instead of individual alerts.

3. **In Windows Security logs, what do a burst of Event ID 4625s followed by a single 4624 against the same account suggest, and what would you check next?**
   *Answer:* A likely successful brute-force/password-guessing attempt (many failures, then one success). Next: check the 4624's logon type and source IP, then look at 4688 process-creation (and Sysmon EID 1/3 if available) on that host for post-logon activity.

---

*Next up (Day 23): Incident response process — the NIST SP 800-61 lifecycle and your role in it as a Tier 1 analyst. Day 24 is Wazuh lab step 6: writing custom alerting rules on your home SOC.*
