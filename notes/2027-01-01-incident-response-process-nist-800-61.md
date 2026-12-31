# Day 23 — Incident Response Process: NIST SP 800-61 and the Tier 1 Analyst's Role

**Date:** 2027-01-01
**Domain:** Security+ SY0-701 — Domain 4 (Security Operations)
**Type:** Study note
**Estimated study time:** 45–60 minutes

---

## 1. What it is

Incident response (IR) is the organized, repeatable process an organization uses to detect, contain, and recover from security incidents — and to learn from them. The de-facto reference is **NIST Special Publication 800-61**, the *Computer Security Incident Handling Guide*.

The classic lifecycle (SP 800-61 Rev. 2) has **four phases**:

```
┌───────────────┐   ┌────────────────────────┐   ┌─────────────────────────────┐   ┌──────────────────────┐
│ 1. PREPARATION│──▶│ 2. DETECTION & ANALYSIS│──▶│ 3. CONTAINMENT, ERADICATION │──▶│ 4. POST-INCIDENT     │
│               │   │                        │   │    & RECOVERY               │   │    ACTIVITY          │
└───────────────┘   └────────────────────────┘   └─────────────────────────────┘   └──────────────────────┘
         ▲                                                                                    │
         └──────────────────────── feedback loop (lessons learned) ◀──────────────────────────┘
```

1. **Preparation** — everything done *before* an incident: incident response plan (IRP), playbooks/runbooks, escalation matrix, on-call roster, logging coverage, EDR/SIEM deployment, jump kits, baseline network traffic, tabletop exercises. **Most of IR quality is decided in this phase.**
2. **Detection & Analysis** — alerts fire (SIEM, EDR, IDS, user reports); analysts triage, validate ("is this a true positive?"), scope, classify severity, and **declare an incident**. Documentation starts *here*, not after.
3. **Containment, Eradication & Recovery** — stop the bleeding (isolate host, disable account, block domain), remove the adversary (wipe/reimage, patch the vector, reset credentials), restore service (from clean backup, with monitoring for reinfection). Containment strategy is a business decision: evidence preservation vs. speed of containment vs. service availability.
4. **Post-Incident Activity** — "lessons learned" meeting, root-cause analysis, incident report, evidence retention, and **feeding improvements back into Preparation** (new detection rules, playbook updates). This is the phase immature SOCs skip — and why they fight the same incident twice.

> **Exam currency note:** NIST published **SP 800-61 Rev. 3 (April 2025)**, which restructures incident response around the six **CSF 2.0 functions** (Govern, Identify, Protect, Detect, Respond, Recover) instead of the four-phase cycle. The SY0-701 exam objectives were written against the four-phase model, so **learn both**: recite the four phases for the exam, but know that Rev. 3 treats IR as continuous risk management woven through the whole CSF.

---

## 2. Why a SOC analyst cares

As a Tier 1 analyst you live almost entirely inside **Phase 2**, but you touch every phase:

- **You are the detection surface.** Most incidents are "declared" (or escalated for declaration) because *you* decided an alert was real. A wrong "false positive" call is how a 40-minute malware cleanup becomes a 3-week ransomware breach.
- **Your triage notes become evidence.** Timestamps, screenshots, raw log excerpts, and the exact query you ran are the first links in the **chain of custody**. Sloppy Phase 2 documentation can make evidence inadmissible or force Tier 2 to redo your work while the attacker moves laterally.
- **You execute containment primitives.** Isolating a host via EDR, disabling an account in AD, or requesting a domain block are Tier 1 actions in most playbooks — done wrong (e.g., powering off a host instead of isolating it), you destroy volatile evidence (RAM, running processes, active sessions).
- **Escalation is a skill, not a failure.** Knowing the escalation criteria in your playbook — and escalating *early* with a clean summary — is what senior analysts judge juniors on. "I escalated within 15 minutes with these five facts" is a strong interview answer.

---

## 3. Detection angle

Think of the lifecycle as a **detection and telemetry checklist**:

| Phase | What a blue teamer instruments / watches |
|---|---|
| Preparation | Log-source health alerts (silence is a signal — if a host stops sending Sysmon/Windows events, that *is* an alert), asset inventory drift, baseline of normal auth/network volume |
| Detection & Analysis | Correlate across sources before declaring: one 4625 = noise; 4625 burst → 4624 → new local admin (4728) → encoded PowerShell (Sysmon EID 1) = incident. Enrich with threat intel on IPs/hashes |
| Containment | Watch for **signs of the attacker noticing**: new persistence created right after you disable an account, C2 beacons switching domains, log-clearing events (Windows 1102) |
| Eradication & Recovery | Re-image validation: scan before reconnect; watch for reinfection from the *original* vector (same phish re-sent, same exposed service re-scanned) |
| Post-Incident | Convert the incident's IoCs and TTPs into **new detection rules** — this is exactly the Wazuh custom-rules work queued up for Day 24's lab |

**Key metrics** (from Day 22): the lifecycle maps directly onto **MTTD** (Phase 2 speed), **MTTR/MTTC** (Phase 3 speed). Post-incident reviews should ask "which phase was slowest, and what telemetry would have sped it up?"

**Evidence handling quick rules for Tier 1:**
- Record *when* (UTC), *what* (host, user, alert ID), *how found* (rule name/query), *what you did* (every action, timestamped).
- Prefer **network isolation over shutdown** unless the playbook says otherwise — RAM is evidence.
- Hash any file you collect (`Get-FileHash -Algorithm SHA256`), store read-only, note who touched it.
- Never tip off a suspected insider through your investigation actions.

---

## 4. Mini quiz

**Q1.** A user reports a suspicious email with an invoice attachment. You confirm the attachment hash hits on threat intel, and EDR shows the attachment spawned `powershell.exe -enc ...`. Which lifecycle phase are you in, and what is your *first* documentation duty?

**Q2.** During containment of a compromised workstation, your colleague unplugs the machine's power "to be safe." Name two things this decision may have destroyed and one situation where it could still be the right call.

**Q3.** Put these in order and name the phase each belongs to: (a) isolate host from the network, (b) build a SIEM detection rule from the incident's IoCs, (c) validate the alert is a true positive, (d) re-image the host, (e) run a tabletop exercise.

### Answers

**A1.** You are finishing **Detection & Analysis** and (because it's confirmed) transitioning into **Containment, Eradication & Recovery**. First documentation duty: open the incident ticket and record the timeline — detection time (UTC), source (EDR/email alert), affected host and user, the observed process chain (attachment → encoded PowerShell), and hash/IoC values. Everything after depends on this record being accurate.

**A2.** Pulling power destroys **volatile memory** (running malware, encryption keys, active network sessions) and may **corrupt disk evidence**; it also can destroy the **command-and-control session** you could have monitored. It can be right when the malware is actively destroying data or detonating ransomware *faster than network isolation can happen* and the playbook prioritizes stopping damage over evidence — that's why containment strategy is a documented, risk-based decision made per incident type, not improvised.

**A3.** (e) Preparation → (c) Detection & Analysis → (a) Containment → (d) Eradication & Recovery → (b) Post-Incident Activity (lessons learned feeding back into Preparation).

---

## 5. Links to your lab

- Day 16 (lab step 4) *was* Phase 2 in miniature: you simulated attacks on WIN-WS01 and detected them on the manager.
- Day 20 (lab step 5) was the **post-incident write-up** — the Phase 4 deliverable.
- **Day 24 (next session) — lab step 6: alerting rules.** You'll write custom Wazuh detection rules from the IoCs of your simulated attack — literally the "feed improvements back into Preparation" loop above. Have your detection timeline write-up from Day 20 open when you start.

*Study sources to cross-read: NIST SP 800-61 Rev. 2 §3 (the four phases) and Rev. 3 overview; CompTIA SY0-701 objective 4.8 (incident response).*
