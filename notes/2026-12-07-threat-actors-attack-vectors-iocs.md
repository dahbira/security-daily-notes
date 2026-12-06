# Day 5 — Threat Actors, Attack Vectors & Indicators of Compromise (IoCs)

**Date:** 2026-12-07  
**Security+ SY0-701 domain:** Threats, Attacks & Vulnerabilities  
**Blue-team focus:** turning “who attacked us?” and “how did they get in?” into practical detection and triage decisions.

---

## 1. What it is

A **threat actor** is the person or group behind malicious activity. An **attack vector** is the path they use to reach or affect a target. An **indicator of compromise (IoC)** is observable evidence that suggests an intrusion, malware execution, unauthorized access, or attacker-controlled infrastructure.

These three ideas answer different triage questions:

| Concept | Triage question | Example |
|---|---|---|
| Threat actor | Who may be behind this, and what do they usually want? | An organized crime group deploying ransomware for extortion |
| Attack vector | How did the activity reach the environment? | Phishing email with a malicious OneDrive link |
| IoC | What evidence can we search for right now? | A suspicious file hash, domain, IP, registry key, or login pattern |

Do not treat IoCs as “proof” by themselves. A single IoC can be stale, shared, spoofed, or legitimate in another context. Good triage combines **indicator + host/user context + timeline + behavior**.

### Common threat actor types

- **Nation-state / APT:** well-resourced, patient, often focused on espionage or strategic access.
- **Organized cybercrime:** financially motivated; common outcomes include ransomware, data theft, fraud, and extortion.
- **Hacktivists:** motivated by ideology, publicity, disruption, or protest.
- **Insiders:** employees, contractors, or vendors misusing authorized access; may be malicious or negligent.
- **Script kiddies / low-skill actors:** use public tools and leaked credentials; noisy but still dangerous.
- **Initial access brokers (IABs):** gain access, then sell it to ransomware crews or other criminals.

### Common attack vectors

- **Email:** phishing links, malicious attachments, QR-code phishing, business email compromise.
- **Web and browser:** drive-by downloads, malicious ads, compromised sites, credential-harvesting pages.
- **Remote access:** exposed RDP, VPN weaknesses, stolen credentials, MFA fatigue, abused remote-management tools.
- **Supply chain / trusted third party:** compromised vendor software, managed-service access, poisoned updates.
- **Removable media:** USB-delivered malware, less common but still relevant in controlled environments.
- **Cloud and identity:** leaked API keys, OAuth consent abuse, token theft, misconfigured storage or overly broad roles.
- **Social engineering:** phone-based password resets, help-desk impersonation, executive pretexting.

---

## 2. Why a SOC analyst cares

A Tier 1 analyst does not need to prove attribution on every alert. In fact, premature attribution is risky. But recognizing the likely actor model helps you answer operational questions:

1. **What is the probable objective?**  
   A ransomware affiliate and a hacktivist may produce different next moves after the same initial compromise.

2. **What should I check next?**  
   If the vector appears to be phishing, check message recipients, clicked URLs, sign-in logs, and mailbox rules. If the vector appears to be exposed RDP, check external connection logs, failed logons, account creation, and endpoint persistence.

3. **How urgent is escalation?**  
   A commodity malware detection on one endpoint may be contained locally. Evidence of hands-on-keyboard activity, valid-account abuse, or domain-wide discovery needs urgent escalation.

4. **Which IoCs are worth searching?**  
   A good analyst extracts indicators, validates them, searches environment-wide, and documents scope: hosts, users, timestamps, source of the indicator, and confidence.

### The practical SOC mindset

Think in this sequence:

1. **What was observed?** Alert, user report, blocked connection, suspicious process, impossible travel, malware detection.
2. **What is the likely vector?** Email, web, remote access, removable media, cloud identity, third party.
3. **What evidence supports or weakens that theory?** Logs, process tree, authentication records, DNS, proxy, EDR timeline.
4. **What is the scope?** One user, one host, multiple recipients, multiple endpoints, shared credentials.
5. **What action is safe now?** Contain host, disable account, block indicator, preserve evidence, escalate.

---

## 3. Detection angle: make IoCs useful, not just copied

IoCs are only valuable when they are **validated, contextualized, and converted into searches or detections**.

### IoC quality checklist

Before acting on an indicator, record:

- **Type:** IPv4, IPv6, domain, URL, file hash, email address, mutex, registry key, certificate thumbprint, user agent.
- **Source:** internal EDR, email gateway, threat-intel feed, ISAC, vendor report, open-source feed.
- **Timestamp:** first seen, last seen, when the feed published it.
- **Confidence:** high, medium, low.
- **Expected false positives:** CDN IPs, cloud storage domains, dynamic DNS, shared hosting, security tools.
- **Recommended action:** monitor, block, hunt, isolate, reset credentials, open incident.

### High-value behavioral clues

Static IoCs expire quickly. Behavior often lasts longer:

| Behavior | Why it matters | Where to check |
|---|---|---|
| Office app spawning PowerShell, cmd, wscript, or mshta | Common malicious-document execution chain | EDR process tree, Windows Event ID 4688, Sysmon Event ID 1 |
| PowerShell with encoded commands or download cradles | Often used for payload retrieval and defense evasion | PowerShell operational logs, command-line telemetry |
| New local admin or unexpected account creation | Persistence or privilege escalation | Windows Security 4720/4732, directory logs, EDR |
| Logons from unusual geography, ASN, device, or time | Credential theft or session abuse | IdP, VPN, cloud audit logs |
| Repeated failed logons followed by success | Password spraying or brute force | VPN/IdP authentication logs |
| DNS queries to newly registered, random-looking, or rare domains | C2, phishing, malware staging | DNS, proxy, firewall |
| Suspicious mailbox forwarding or inbox rules | BEC, data theft, persistence after account compromise | M365 audit logs, Exchange transport/rule events |
| Mass file rename/encryption notes or shadow-copy deletion | Ransomware behavior | EDR, file server logs, endpoint telemetry |

### Example hunting logic

A raw indicator like `malicious-example[.]com` should become a scoped hunt:

```text
Search DNS, proxy, firewall, EDR network events, and email logs
for the domain and its subdomains.
Time window: feed first-seen date minus 7 days through present.
Group results by host, user, process, URL, and action.
Escalate if you find successful connections, payload download,
authentication after the click, or follow-on execution.
```

For Windows process hunting:

```text
Parent process: winword.exe OR excel.exe OR outlook.exe
Child process: powershell.exe OR cmd.exe OR wscript.exe OR cscript.exe OR mshta.exe
Action: review command line, user, host, file path, network connection, and EDR verdict
```

For identity hunting:

```text
Look for:
- impossible travel
- MFA denied repeatedly, then approved
- new device or unfamiliar ASN
- mailbox rule creation after sign-in
- OAuth consent granted to a new or low-reputation app
```

### IoC handling pitfalls

- **Do not block an IP just because it appears in a feed.** Cloud and CDN IPs change ownership and can disrupt business traffic.
- **Do not treat a hash as the whole story.** One changed byte creates a new hash; look for signer, path, parent process, and behavior too.
- **Do not pivot without documenting.** Record why each search was run and what it found.
- **Do not confuse attribution with evidence.** “Looks like APT29” is not a triage conclusion unless you have validated TTPs, infrastructure, tooling, and intelligence support.

---

## 4. Practical triage mini-scenario

**Alert:** User reports an email claiming to be a Microsoft 365 password expiry notice. The user clicked the link and entered credentials.

**Good first-pass theory:** phishing-led credential compromise.

**Immediate pivots:**

1. Email gateway: who else received the same sender, subject, URL, or attachment?
2. IdP logs: successful sign-in after the click? New device, unusual ASN, impossible travel, MFA changes?
3. Mailbox audit: new forwarding rule, delegated access, suspicious sent mail?
4. Endpoint: did the browser or another process download a file or make a suspicious connection?
5. Scope: any other users clicking the same URL?

**Possible IoCs to extract:**

- Sender address and reply-to address
- URL and final redirect domain
- Hosting IP, but only after checking shared-hosting risk
- Message ID and subject
- Any file hash, filename, or domain observed after the click

**Safe containment actions, depending on policy:**

- Reset the user’s password and revoke active sessions.
- Require MFA re-registration review if factors were changed.
- Remove malicious mailbox rules.
- Block validated domains or URLs at the email/web controls.
- Search for other recipients and clicks before declaring scope complete.

---

## 5. Analyst notes template

Use this structure in the ticket:

```text
Summary:
Observed at:
User / host:
Initial vector hypothesis:
Evidence:
- Email:
- Identity:
- Endpoint:
- Network:
IoCs extracted:
- Type | Value | Source | Confidence | First/last seen | Action
Scope checked:
Containment taken:
Escalation reason:
Remaining unknowns:
Recommended next steps:
```

---

## 6. Mini quiz

**Q1. Which statement best separates an attack vector from an IoC?**  
A. They are interchangeable terms for malware.  
B. The vector is the delivery path; the IoC is evidence left behind or observed.  
C. The vector is always an IP address; the IoC is always a file hash.  
D. The vector is attacker attribution; the IoC is the business impact.

**Answer:** B. Example: phishing email is the vector; the clicked domain or suspicious sign-in is an IoC.

---

**Q2. Why should you avoid immediately blocking every IP from a threat-intel feed?**  
A. IP addresses are never useful in investigations.  
B. Blocking always requires management approval first.  
C. IPs may be shared cloud/CDN infrastructure, stale, or reassigned, causing false positives and outages.  
D. Threat-intel feeds only contain domains.

**Answer:** C. Validate context and confidence before enforcement.

---

**Q3. A user clicks a credential-phishing link. Which pivot is most important for determining whether the compromise became active account abuse?**  
A. Check only whether the email gateway blocked the message.  
B. Review IdP/VPN authentication and mailbox audit logs for suspicious sign-in, MFA changes, forwarding rules, or sent mail.  
C. Reimage the user’s laptop before checking anything else.  
D. Search for the sender’s IP address on social media.

**Answer:** B. The vector may be email, but impact is confirmed through identity, mailbox, endpoint, and network evidence.

---

## Key takeaway

Strong SOC work is not “find an IoC and block it.” It is **build a defensible timeline**: likely vector, affected identities and hosts, evidence of execution or account abuse, scope, containment, and what remains unknown. Threat-actor context can guide hypotheses, but your ticket should stand on observable evidence.
