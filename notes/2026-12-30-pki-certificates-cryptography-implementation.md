# Day 21 — PKI, Certificates & Cryptographic Implementation

**Date:** 2026-12-30 · **Track:** Security+ SY0-701 rotation · **Domain:** 3 — Implementation · **Type:** Study note
**Previous:** [Day 20 — Wazuh lab step 5: detection timeline write-up](2026-12-27-wazuh-lab-05-detection-timeline-writeup.md)

---

## 1. What this is

Day 19 covered secure *protocols*. Today is about the machinery underneath them: how cryptographic primitives are actually **implemented** in an enterprise — keys, certificates, and the trust system that ties them together.

Three building blocks, each with a distinct job:

1. **Symmetric encryption** (AES, ChaCha20) — one shared key encrypts and decrypts. Fast, so it carries the bulk of the world's data (disk encryption, TLS session traffic). Its weakness is *key distribution*: how do both ends get the same secret without an attacker copying it?
2. **Asymmetric encryption** (RSA, ECC) — a mathematically linked key pair: a public key you publish, a private key you guard. Slow, so it's used for small, critical jobs: key exchange, digital signatures, and authentication. "Encrypt with public, sign with private."
3. **Hashing** (SHA-256, bcrypt, Argon2) — one-way transformation. Used for integrity checks and password storage. Hashing is *not* encryption — there is no key and no decryption.

**PKI (Public Key Infrastructure)** is the system that answers the trust question: "how do I know this public key really belongs to this server?" A **Certificate Authority (CA)** signs a **certificate** binding a public key to an identity (domain, organization, user). Your OS and browser ship with a **trust store** of root CAs; any certificate chaining to one of them is trusted. Supporting pieces you must know:

- **CSR** — Certificate Signing Request: what you send a CA to get a certificate issued.
- **CRL / OCSP** — revocation checking: how clients learn a certificate was killed early. OCSP stapling lets the server attach a fresh revocation status itself.
- **Certificate chaining** — leaf → intermediate CA → root CA. Intermediates exist so the root key can stay offline.
- **Self-signed certificate** — signed by its own key. Fine for labs, a red flag in production (no third party vouches for it).
- **Wildcard vs SAN** — `*.example.com` covers subdomains; SAN (Subject Alternative Name) lists multiple explicit names.

And the three states of data, which dictate which controls apply: **at rest** (BitLocker, LUKS, database TDE), **in transit** (TLS, IPsec, SSH — Day 19), and **in use** (data being processed in memory; protected by Trusted Execution Environments / confidential computing). The exam loves this triad, and so do interviewers.

## 2. Why a SOC analyst cares

1. **Certificates are identity — and attackers forge identity.** Phishing sites with valid Let's Encrypt certificates, lookalike domains minted hours before a campaign, self-signed certs on command-and-control servers. Certificate metadata is one of your best free detection feeds.
2. **The trust store is an attack surface.** If malware or a malicious insider installs a rogue root CA on a machine, every "secure" connection from that host can be silently intercepted. Trust-store tampering is a persistence-and-interception technique, not an administrative footnote.
3. **Weak and expired crypto is a finding, not trivia.** Expired certificates cause outages (and panicked workarounds that disable validation — a gift to attackers). RSA-1024 keys, SHA-1 signatures, and TLS 1.0 fallbacks are audit findings you will ticket, and downgrade attempts you will alert on.
4. **Password storage is an incident multiplier.** When a database leaks, the difference between salted bcrypt/Argon2 hashes and unsalted MD5 is the difference between "reset passwords" and "assume every account is compromised, including reused credentials elsewhere."
5. **Internal PKI (especially Active Directory Certificate Services) is a privilege-escalation path.** Misconfigured certificate templates let ordinary users request certificates as domain admins (the ESC-family attacks, published as "Certified Pre-Owned"). Blue teams now audit AD CS the way they audit Group Policy.
6. **Key management failures are breaches.** Hardcoded keys in repos, private keys in shared folders, TLS keys copied to every web server "for convenience." Day 15 covered exposed keys as an attack vector; today is about what *correct* implementation looks like so you can spot the opposite.

## 3. Detection angles (the blue-team part)

### 3.1 Hunt bad and suspicious certificates
- **Self-signed certs on internet-facing or client-facing services.** In production, almost nothing legitimate is self-signed. Alert on `issuer == subject` in TLS logs (Zeek `ssl.log` carries both).
- **Brand-new certificates on old infrastructure, or free-CA certs on lookalike domains.** Monitor **Certificate Transparency (CT) logs** — every publicly trusted certificate is published. Services (crt.sh, commercial monitors) can watch for certificates containing your organization's name or confusingly similar strings. A cert for `yourcompany-helpdesk.com` appearing today is a phishing site being stood up today.
- **Certificate mismatches:** the cert presented doesn't match the destination (wrong CN/SAN), or a long-lived site suddenly changes issuer. Both can indicate interception or infrastructure hijack.
- Splunk-flavored example:
  ```spl
  index=zeek sourcetype=zeek:ssl issuer=subject
  | stats count by src_ip, dest_ip, server_name, issuer
  | sort - count
  ```

### 3.2 Audit the trust store
- Baseline the trusted root CAs on endpoints (they should match your image/GPO). Alert on additions — a new local root CA on a workstation is how malware and shady "web filter" tools enable TLS interception.
- Windows: audit the relevant registry hives (`HKLM\SOFTWARE\Microsoft\SystemCertificates\Root`) via your EDR or a periodic script; on Linux watch `/etc/ssl/certs` and `update-ca-certificates` runs.
- **Legitimate TLS inspection** (corporate egress proxy) works exactly this way — a trusted internal CA re-signing traffic. Know your proxy's CA name so you don't chase your own security tool, and so you notice when the interception CA appears somewhere it shouldn't.

### 3.3 Watch AD CS like a Tier-1 target
- Enable Certificate Services auditing and forward the events. The big ones: **Event 4886** (certificate request received) and **4887** (certificate issued).
- Alert patterns: a low-privilege user requesting a certificate from a template that allows **client authentication** and lets the *requester supply the subject name* (the ESC1 misconfiguration) — that's a domain-admin-equivalent cert being minted; machine accounts requesting user-auth templates; sudden bursts of enrollments from one account.
- Tools like **Certipy** (attacker) and **Certify / PSPKIAudit** (defender) enumerate these misconfigurations — running the audit yourself is a legitimate, impressive home-lab and interview topic.

### 3.4 Weak crypto sweeps
- Scan for certificates with **RSA ≤ 1024-bit keys, SHA-1 signatures, or short validity anomalies** (both absurdly short — a sign of automation or testing — and absurdly long).
- Alert on deprecated protocol/cipher negotiation (TLS 1.0/1.1, RC4, export ciphers) — overlaps with Day 19's downgrade detection; here the fix is certificate and cipher-suite hygiene on the server side.
- Inventory encryption-at-rest: which endpoints have BitLocker/FileVault/LUKS *actually enabled and escrowed*? An unencrypted stolen laptop is a reportable breach in many jurisdictions; a drift report is a detection.

### 3.5 Keys where keys should not be
- Alert on private-key file patterns (`.key`, `.pem`, `.pfx`, `id_rsa`) in shared drives, web roots, and outbound transfers. Sysmon Event ID 11 (file create) and DLP rules both work.
- Repo scanning (gitleaks, trufflehog, GitHub secret scanning) for committed keys and certificates — finding one before an attacker does is a genuine SOC win.

## 4. Lab tie-in (optional, ~15 min)

Your Wazuh dashboard on LNX-SRV01 (192.168.1.150) ships with **self-signed certificates** — a perfect, safe specimen of today's topic.

1. From LNX-SRV01 (or any lab VM), inspect the dashboard certificate:
   ```bash
   echo | openssl s_client -connect 192.168.1.150:443 -servername 192.168.1.150 2>/dev/null | openssl x509 -noout -issuer -subject -dates -fingerprint -sha256
   ```
2. **Execute and record your output here:** issuer, subject, validity window, and SHA-256 fingerprint.
3. Answer for yourself: is `issuer == subject`? (It should be — that's the definition of self-signed.) Would this certificate pass the "alert on self-signed" hunt from §3.1? In production, what would you replace it with (internal CA? public CA?) and why?
4. Bonus: find the certificate files on disk (`/etc/wazuh-dashboard/certs/` in a default all-in-one install) and check their permissions (`ls -l`). Who can read the private key? Record what you find.

This is exactly the kind of evidence-gathering you'll do when a scanner flags "self-signed certificate" on a real asset: verify, identify the purpose, decide ticket vs. accepted risk.

## 5. Mini quiz

**Q1.** TLS uses asymmetric crypto for the handshake but symmetric crypto for the actual session data. Why not just use RSA/ECC for everything?

<details><summary>Answer</summary>
Asymmetric operations are orders of magnitude slower than symmetric ones, and RSA/ECC can only encrypt very small payloads. So asymmetric crypto solves the *hard* problem — authenticating the server and securely agreeing on a shared secret (key exchange) — and fast symmetric ciphers (AES/ChaCha20) encrypt the bulk traffic with that secret. It's a hybrid design: each primitive does the job it's good at.
</details>

**Q2.** A leaked user database contains passwords hashed with unsalted MD5. Why is this dramatically worse than salted bcrypt, and what two attacks does salting specifically defeat?

<details><summary>Answer</summary>
MD5 is a fast, general-purpose hash — attackers can try billions of guesses per second on consumer GPUs. Without salts, identical passwords produce identical hashes (crack one, crack all), and precomputed **rainbow tables** can reverse common passwords instantly. Salting gives every hash a unique random input, defeating rainbow tables and forcing per-password cracking; bcrypt/Argon2 add deliberate slowness (and Argon2 adds memory-hardness), making mass guessing impractical. For the SOC: the storage scheme determines the blast radius of the breach and the urgency of the response.
</details>

**Q3.** Your CT-log monitor alerts that a certificate was just issued for `mapelead-support.com` (one letter off a real company). Nothing has contacted that domain yet. What do you do with a detection that has produced zero network traffic?

<details><summary>Answer</summary>
Treat it as an early-warning indicator — the infrastructure stage of a phishing campaign. Actions: document the certificate details (issuer, SANs, issuance time), preemptively block/sinkhole the domain at DNS and the proxy, add it to email-gateway watch lists (sender domains, links in mail bodies), and alert on any internal lookups or connections to it. This is proactive defense: you detected the attack *before* the first lure was sent, which is the entire point of CT-log monitoring.
</details>

---

## Key takeaways

- Symmetric for bulk, asymmetric for exchange and signatures, hashing for integrity and password storage — and PKI to make public keys trustworthy.
- Certificates are identity documents: monitor their issuance (CT logs), their quality (self-signed, weak keys, SHA-1), and their store (rogue root CAs).
- Internal PKI — AD CS above all — is a privilege-escalation path; audit templates and watch enrollment events 4886/4887.
- Know the three states of data (at rest, in transit, in use) and which control covers each — exam question and interview favorite alike.

**Next:** Day 22 moves into Domain 4 — Operations: incident response process and the IR lifecycle.
