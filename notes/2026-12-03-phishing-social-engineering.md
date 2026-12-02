# Day 1 — Phishing & Social Engineering (SY0-701: Threats, Vulnerabilities & Mitigations)

**Date:** 2026-12-03 · **Track:** Security+ SY0-701, Domain — Threats/Attacks · **Type:** Study note

---

## What it is

Social engineering is the manipulation of people into performing actions or revealing information they shouldn't. **Phishing** is its most common delivery vehicle: a message (email, SMS, voice call, chat) that impersonates a trusted party to steal credentials, deliver malware, or trigger a fraudulent action.

Key variants a Tier 1 analyst must recognize on sight:

| Variant | Channel / Target | Example |
|---|---|---|
| Phishing | Mass email | Fake Microsoft 365 "password expires today" page |
| Spear phishing | Targeted email at a specific person/team | "CEO" emailing finance about an urgent invoice |
| Whaling | Spear phishing aimed at executives | Fake legal subpoena sent to a CFO |
| Vishing | Voice call | "IT helpdesk" calling to "verify your OTP" |
| Smishing | SMS | Fake bank alert with a shortened link |
| Business Email Compromise (BEC) | Compromised or spoofed mailbox | Vendor "bank details have changed" request |
| Pretexting | Any channel, built on an invented scenario | Attacker poses as an auditor needing "routine" access |

Why it works: it exploits **human trust and urgency**, not software bugs — so no patch fully fixes it. It is consistently the top initial access vector in real-world breach reports.

## Why a SOC analyst cares

- **Volume:** In most SOCs, user-reported phishing and phishing-delivered alerts are the single largest ticket category. Triage speed and accuracy here define a Tier 1 analyst.
- **It's the entry point:** Phishing is how credential theft, malware droppers, and BEC begin. Catch it at the inbox and you prevent the incident; miss it and you're doing incident response at 2 a.m.
- **Triage is a repeatable skill:** Verdicts (malicious / spam / benign) follow a checklist — sender, headers, links, attachments, context — and that checklist is exactly what interviews test when they ask "walk me through how you'd investigate a phishing email."

## Detection angle

What to actually look at when a phishing report lands:

1. **Sender analysis** — Display name vs. actual address; lookalike domains (`m1crosoft.com`, `paypa1.com`); free webmail sending "corporate" mail; newly registered domains.
2. **Headers** — Check `Return-Path`, `Received` chain, and SPF/DKIM/DMARC results (`Authentication-Results` header). A `fail` on all three for a "trusted" sender is a strong malicious signal.
3. **URLs** — Hover/deobfuscate before clicking anything; defang (`hxxps://`, `[.]`) before sharing; check reputation in VirusTotal / urlscan.io; watch for open redirects and URL shorteners hiding the real destination.
4. **Attachments** — Hash and detonate in a sandbox (or check the hash on VirusTotal); be suspicious of `.html` attachments (credential phishing), `.iso`/`.img` and password-protected zips (common malware delivery).
5. **Content & context** — Urgency, threats, gift cards, "confidential" requests, mismatched tone, requests that bypass normal process (new bank details, gift-card purchases).
6. **Scope check** — Search the mail gateway / SIEM for the same sender, subject, or URL across the org: who else received it, who clicked, who entered credentials? Clickers need password resets, not just the reporter.

**MITRE ATT&CK mapping:** T1566 (Phishing) and sub-techniques T1566.001 (Spearphishing Attachment), T1566.002 (Spearphishing Link), T1566.003 (Spearphishing via Service).

**Quick KQL starter (Microsoft Sentinel / Defender) to hunt for similar messages:**

```kusto
EmailEvents
| where TimeGenerated > ago(24h)
| where SenderFromAddress has "suspicious-domain.com"
   or Subject has "Urgent: Verify your account"
| project TimeGenerated, RecipientEmailAddress, SenderFromAddress, Subject, DeliveryAction
| sort by TimeGenerated desc
```

## Mini quiz

**Q1.** An email arrives from `ceo@company-ngr.com` (the real domain is `company-ng.com`) asking finance to urgently change a vendor's bank details. SPF passes because the attacker owns the lookalike domain. What is this attack called, and what's the strongest non-technical verification step?

**A1.** Business Email Compromise (BEC) via a lookalike/typosquatted domain. Out-of-band verification: call the requester on a *known, previously recorded* number (never one from the email itself) to confirm before acting.

**Q2.** A reported email has SPF = pass, DKIM = pass, DMARC = pass. Can you mark it benign? Why or why not?

**A2.** No. Passing authentication only proves the message came from infrastructure authorized for that domain. The domain itself may be attacker-registered (as in Q1), or the sender's mailbox may be genuinely compromised. Authentication results are one signal, not a verdict — still inspect URLs, attachments, and intent.

**Q3.** In MITRE ATT&CK, which technique ID covers phishing, and what are its three sub-techniques?

**A3.** T1566 (Phishing): T1566.001 — Spearphishing Attachment, T1566.002 — Spearphishing Link, T1566.003 — Spearphishing via Service (e.g., social media / chat apps).

---

*Tomorrow: Day 2 — Malware types & delivery mechanisms (threats/attacks track). Day 4 switches to the Wazuh home lab: Step 1 — installing the Wazuh manager.*
