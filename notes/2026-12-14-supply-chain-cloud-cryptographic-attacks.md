# Supply Chain, Cloud-Based & Cryptographic Attacks

**Date:** 2026-12-14
**Domain:** Security+ SY0-701 — Domain 1: General Security Concepts / Threats, Vulnerabilities & Mitigations
**Format:** Blue-team study note — what it is, why a SOC analyst cares, detection angles, mini quiz

---

## 1. Supply Chain Attacks

### What it is
A supply chain attack compromises an organization **indirectly** — instead of attacking the target's perimeter, the adversary compromises something the target already trusts: a software vendor's build pipeline, a managed service provider (MSP), a hardware manufacturer, or a widely used open-source dependency. One upstream compromise cascades into thousands of downstream victims.

Classic patterns:

- **Malicious software updates** — attacker implants a backdoor into a legitimate, signed update (e.g., the SolarWinds Orion SUNBURST incident, 2020).
- **Compromised open-source packages** — typosquatted or hijacked packages on npm/PyPI that exfiltrate credentials on install.
- **MSP/compromise-as-a-pivot** — one MSP credential set unlocks every downstream client (e.g., the Kaseya VSA incident, 2021).
- **Hardware/firmware implants** — tampering before the device is even delivered.

### Why a SOC analyst cares
- You cannot firewall your way out of a trusted update. Detection shifts from "block the bad thing at the edge" to **behavioral analysis of trusted software doing unusual things**.
- The CISA KEV catalog (covered in the Dec 8 note) increasingly lists supply-chain-linked CVEs — vendor advisories must be triaged fast.
- Third-party risk is now a board-level topic; SOC alerts involving vendor software carry high escalation priority.

### Detection angles
- **Signed binary, suspicious behavior:** a vendor-signed process spawning child processes (e.g., `SolarWinds.BusinessLayerHost.exe` spawning `powershell.exe` or making rare outbound connections) — watch parent/child chains, not signatures.
- **Rare outbound beacons from servers:** a management/monitoring server initiating connections to unfamiliar domains, especially with low-and-slow timing (SUNBURST used DGA-like `*.appsync-api.*.avsvmcloud.com` subdomains).
- **Endpoint telemetry on developer/CI machines:** credential file access (`.npmrc`, `.aws/credentials`) by unexpected processes — a hallmark of malicious package install scripts.
- **Integrity monitoring:** hash changes on critical binaries, drivers, or firmware outside a documented change window.
- **Wazuh angle:** file integrity monitoring (FIM) alerts on system directories + Sysmon Event ID 1 (process creation) with `OriginalFileName` and `Hashes` fields to validate "trusted" binaries.

---

## 2. Cloud-Based Attacks

### What it is
Attacks that target, abuse, or originate from cloud services. For SY0-701 the key patterns are:

- **Misconfigured storage** — public S3 buckets / blob containers exposing data (still one of the most common breach causes).
- **Credential & token theft** — stolen access keys from repos, phishing, or instance metadata services (IMDS). The SSRF-to-metadata path (`169.254.169.254`) is how many AWS key thefts happen.
- **Account takeover & privilege escalation via IAM** — overly permissive roles; attacker assumes roles to move laterally within a tenant.
- **Abuse of legitimate cloud services** — C2 over trusted domains (Google Drive, Dropbox, OneDrive), phishing pages hosted on `*.azurewebsites.net` / `*.web.app`, SEO-poisoned "login" portals.
- **Cryptomining / resource hijacking** — stolen keys used to spin up expensive compute for mining.

### Why a SOC analyst cares
- Cloud control-plane logs (AWS CloudTrail, Azure Activity Log, GCP Audit Logs) are your new "firewall logs." If you can't read `ConsoleLogin`, `AssumeRole`, and `PutObject` events, you can't investigate a cloud incident.
- Attackers blend into allowlisted SaaS traffic — detection depends on **identity and behavior analytics**, not domain blocklists.
- Lagos/Nigeria context: fintechs run heavily on AWS/Azure; SOC roles increasingly ask for cloud log familiarity.

### Detection angles
- **CloudTrail / Azure Activity Log:** `ConsoleLogin` with `MFAUsed = No`, `AssumeRole` from unusual IPs, `GetCallerIdentity` bursts (attacker recon), `CreateAccessKey` on accounts that never use keys.
- **Impossible travel:** logins from Lagos and Frankfurt within 30 minutes on the same identity.
- **Storage exposure:** `PutBucketAcl`/`PutBucketPolicy` making resources public; alert on any public-read grant.
- **Metadata abuse:** web servers making requests to `169.254.169.254` — legitimate apps almost never do this.
- **Beaconing to SaaS:** sustained periodic HTTPS to file-sharing domains from servers (not user endpoints) — legitimate backups exist, so baseline first, then alert on deviations.

---

## 3. Cryptographic Attacks

### What it is
Attacks that weaken, bypass, or exploit cryptography rather than breaking math head-on:

- **Downgrade attacks** — force a connection to fall back to a weaker protocol/cipher (e.g., POODLE forcing TLS → SSL 3.0; forcing NTLMv1 instead of Kerberos). The attacker doesn't break strong crypto — they negotiate it away.
- **Collision attacks** — find two different inputs with the same hash (practical against MD5 and SHA-1; e.g., the Flame malware abused an MD5 collision to forge a Microsoft code-signing certificate).
- **Birthday attacks** — the probability math behind collisions: with an n-bit hash, a collision can be found in roughly 2^(n/2) operations. This is why 128-bit hashes give only ~64-bit collision resistance.
- **Key/certificate abuse** — stolen private keys, rogue or self-signed certs, expired certs on intercepting proxies.
- **Pass-the-hash / ticket attacks** (link to the Dec 9 auth note) — abusing authentication cryptography without cracking it.

### Why a SOC analyst cares
- Legacy protocol alerts (SSLv3, TLS 1.0, SMBv1, NTLMv1) are **high-value, low-noise detections** — almost nobody should be using them in 2026.
- Downgrade attempts are often the first observable sign of an on-path attack (links to the Dec 11 wireless/on-path note).
- Certificate anomalies (self-signed certs on internal services, sudden cert changes) can reveal interception or C2.

### Detection angles
- **Protocol inventory & alerting:** Zeek/Suricata or firewall logs flagging TLS versions < 1.2; Windows event logs for NTLMv1 (`4624` with `LmPackageName: NTLMv1`).
- **TLS fingerprinting (JA3/JA3S):** client hello fingerprints that don't match the claimed user agent — catches malware using custom TLS stacks.
- **Certificate watch:** new/self-signed certs appearing on internal services, cert transparency log monitoring for lookalike domains.
- **Hash hygiene:** flag any software signed with MD5/SHA-1 signatures in the environment — a policy violation and a risk indicator.

---

## Quick Reference Table

| Attack | Core idea | Primary detection surface |
|---|---|---|
| Supply chain | Poison what the target trusts | Behavioral analysis of signed/trusted processes, FIM |
| Cloud misconfig/abuse | Exploit exposed or over-permissive cloud | CloudTrail/Activity Log, IAM anomalies, public ACLs |
| Downgrade | Negotiate away strong crypto | Legacy protocol/version alerts (SSLv3, TLS1.0, NTLMv1) |
| Collision/birthday | Forgery via hash weakness (MD5/SHA-1) | Signature algorithm auditing, cert monitoring |

---

## Mini Quiz

**Q1.** Your SIEM shows a vendor-signed monitoring-agent binary on a server spawning `powershell.exe` and connecting to an unfamiliar domain every 4 hours. The file hash matches the vendor's official release. What attack class should you suspect, and why doesn't the valid signature clear it?

**Q2.** In AWS CloudTrail you see `ConsoleLogin` with MFA used, followed immediately by `CreateAccessKey` and `AttachUserPolicy` granting `AdministratorAccess`, all from an IP in a country where the company has no staff. Name two attack stages this maps to and one immediate containment step.

**Q3.** Using birthday-attack math, approximately how many operations are needed to find a collision in a 128-bit hash? Is MD5 (128-bit) safe for file-integrity signatures?

### Answers
1. **Supply chain attack (trojanized trusted software).** A valid signature only proves the binary came from the vendor's signing process — if the vendor's build pipeline was compromised (as with SolarWinds), the malicious code is signed too. Behavior (unexpected child processes, rare periodic beacons) is the real signal.
2. **Stages:** initial access / account takeover, then persistence + privilege escalation (new access key = persistence; admin policy = privilege escalation). **Containment:** disable/deactivate the access key and revoke active sessions immediately (and scope how the console credentials were phished).
3. **~2^64 operations** (2^(128/2)) for a brute-force collision. **No** — MD5 has practical collision attacks far cheaper than 2^64 (collisions can be generated in seconds on commodity hardware), so it's broken for integrity/signing purposes even though the naive birthday bound alone wouldn't doom it.

---

*Part of the daily blue-team study series. Previous: [Wireless & on-path attacks](2026-12-11-wireless-on-path-attacks.md), [Indicators of malicious activity](2026-12-13-indicators-of-malicious-activity.md). Next lab step (day 12): Sysmon configuration on WIN-WS01 wired into the Wazuh manager.*
