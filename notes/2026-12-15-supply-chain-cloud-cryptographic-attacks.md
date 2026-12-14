# Day 9 — Supply Chain, Cloud-Based & Cryptographic Attacks

**Track:** CompTIA Security+ SY0-701 — Domain: Threats, Vulnerabilities & Mitigations
**Audience:** Aspiring SOC Analyst (blue-team perspective)
**Date:** 2026-12-15

---

## 1. What These Attacks Are

### Supply chain attacks
Instead of attacking you directly, the adversary compromises something you *trust*: a software vendor, an update mechanism, a third-party library, a managed service provider, or even hardware firmware. One compromised supplier becomes a stepping stone into hundreds or thousands of downstream victims. Classic patterns:

- **Malicious software update** — attacker pushes a trojanized update through a vendor's legitimate signing/distribution pipeline (the SolarWinds SUNBURST pattern).
- **Dependency/package poisoning** — a malicious package uploaded to npm/PyPI with a name similar to a popular one (**typosquatting**), or a legitimate package maintainer's account is hijacked (**dependency confusion** when a public package shadows a private internal one).
- **MSP/MSSP compromise** — the attacker hits your service provider and rides their privileged access into your network.

### Cloud-based attacks
Attacks that target or abuse cloud services and misconfigurations rather than on-prem infrastructure:

- **Exposed storage** — publicly readable S3 buckets / Azure blobs leaking data.
- **Stolen access keys** — hardcoded API keys in GitHub repos, keys leaked in logs, keys stolen from compromised endpoints and used from attacker infrastructure.
- **Instance metadata service (IMDS) abuse via SSRF** — tricking a web app into requesting `169.254.169.254` to steal temporary IAM credentials.
- **Abusing cloud for C2** — attackers host command-and-control on legitimate cloud services (compromised SaaS tenants, cloud storage, pastebins) so traffic blends into normal business traffic.

### Cryptographic attacks
Attacks that weaken, bypass, or trick cryptography:

- **Downgrade attack** — forcing a connection to fall back to a weaker protocol/cipher (e.g., TLS 1.3 → SSLv3, POODLE-style) so it can be decrypted or tampered with.
- **Collision attack** — finding two different inputs that produce the same hash. Practical against MD5/SHA-1; used to forge certificates or tamper with signed files.
- **Birthday attack** — the probability shortcut behind collisions: because of the birthday paradox, finding *any* collision in an n-bit hash takes roughly 2^(n/2) work, not 2^n. A 128-bit hash gives only ~64 bits of collision resistance.
- **On-path (MITM) with crypto stripping** — e.g., SSL stripping, where the attacker silently turns HTTPS into HTTP.

---

## 2. Why a SOC Analyst Cares

- **Supply chain attacks arrive wearing a trusted costume.** The malicious process is signed, the update server is legitimate, the parent process is your own software vendor's agent. Pure "is it signed?" logic fails — you need behavioral detection and threat-intel-driven hunting.
- **Cloud control-plane logs are the new perimeter logs.** A stolen AWS key used from an unusual ASN at 3 a.m. is exactly the kind of alert a Tier 1 analyst triages. You can't secure what you don't log — CloudTrail / Azure Activity Log / GCP Audit Logs must be on your radar.
- **Crypto failures are quiet.** A downgrade attack doesn't crash anything; it just makes traffic readable. You detect it through configuration baselines, TLS fingerprinting, and vulnerability scans — not through a big red alarm.
- These three categories are **heavily tested on SY0-701** and heavily referenced in real incident post-mortems — knowing them makes your triage notes smarter ("possible dependency confusion — check internal vs public package versions").

---

## 3. Detection Angles (what you'd actually look for)

### Supply chain
- Legitimately signed binaries exhibiting **abnormal behavior**: vendor agent spawning `powershell.exe`, `cmd.exe`, or making unexpected outbound connections to rare domains.
- Newly observed child processes or network destinations from long-installed software (baseline deviation).
- Threat intel: hash/domain IoCs from vendor breach disclosures — sweep proxy, DNS, and EDR telemetry for retro-matches.
- Build/dependency hygiene signals: sudden version bumps of internal packages from public registries (dependency confusion).

### Cloud
- CloudTrail anomalies: `ConsoleLogin` from impossible-travel geographies, `GetCallerIdentity` / `ListBuckets` bursts from a new source (recon), `PutBucketPolicy` making a bucket public, `CreateAccessKey` on an account that never uses keys.
- API calls from IP ranges outside your known corporate/VPN egress — especially consumer ISPs or known VPS providers (AWS keys used from a DigitalOcean box = bad day).
- Outbound traffic from endpoints to cloud storage domains they never touched before (possible C2 or exfil staging).

### Cryptographic
- TLS inspection/Zeek logs showing legacy protocol versions (TLS 1.0/1.1, SSLv3) or weak ciphers in use on segments where policy forbids them → possible downgrade.
- Certificate anomalies: a certificate for a familiar domain with a **different issuer, short validity, or hash algorithm MD5/SHA-1** → possible forged cert / on-path interception.
- Internal scans flagging services that still *offer* weak ciphers — a downgrade attack needs a server willing to downgrade; report these for remediation.

---

## 4. Mini Quiz

**Q1.** An attacker uploads a package named `requests-utils` to PyPI, hoping developers mistype the real `requests` library. What is this technique called, and why is it a supply chain attack?
<details><summary>Answer</summary>Typosquatting. It's a supply chain attack because it compromises the software *supply* (a third-party dependency) rather than attacking the target directly — the victim imports the malicious code themselves.</details>

**Q2.** A 160-bit hash (like SHA-1) offers about how many bits of *collision* resistance, and what principle explains why?
<details><summary>Answer</summary>Roughly 80 bits (2^80). The birthday paradox: finding *any* two colliding inputs is much easier than matching one specific hash, taking about 2^(n/2) operations for an n-bit hash.</details>

**Q3.** Your TLS logs suddenly show several sessions negotiated with TLS 1.0 on a server configured to prefer TLS 1.3, all sourced from one internal host. What attack class should you suspect, and what's your first containment thought?
<details><summary>Answer</summary>A downgrade attack (possibly combined with an on-path/MITM position). First containment thought: isolate or investigate the source host — an on-path attacker must be positioned on the network path — and verify/disable legacy protocol support on the server so the downgrade path is closed.</details>

---

## 5. One-Line Takeaway

> Trust is an attack surface: verify behavior, not just signatures; log your cloud control plane; and never let your services negotiate crypto weaker than your policy.

*Next up (Day 10): continuing the threats/attacks domain. Day 12 = Wazuh lab step 3 (Sysmon config on WIN-WS01).*
