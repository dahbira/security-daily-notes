# Day 21 — Cryptography & PKI Implementation

**Track:** Security+ SY0-701 — Implementation domain
**Date:** 2026-12-29 | **Type:** Study note

---

## What it is

Cryptography is the toolbox that turns readable data into something only the intended party can use. As an implementation-domain topic, the exam (and the job) expects you to know *which tool does what* and *where each one runs*:

- **Symmetric encryption** — one shared key encrypts and decrypts. Fast, used for bulk data. Examples: **AES-256** (the modern default), **ChaCha20** (fast on mobile/no hardware acceleration). Weakness: key distribution — how do both sides get the same key safely?
- **Asymmetric encryption** — a key *pair*: public key encrypts/verifies, private key decrypts/signs. Slower, so it's used to exchange symmetric keys and sign, not to bulk-encrypt. Examples: **RSA**, **ECC** (same strength as RSA with much smaller keys — used in modern TLS and mobile).
- **Hashing** — one-way fingerprint of data (SHA-256). Not encryption — you can't "unhash". Used for integrity checks and password storage. Passwords should use slow, salted hashes: **bcrypt, scrypt, Argon2** — never MD5 or SHA-1, which are broken for security use.
- **Digital signatures** — private key signs a hash of the message; anyone verifies with the public key. Gives **integrity + authenticity + non-repudiation**.
- **PKI (Public Key Infrastructure)** — the trust system built on certificates. A **Certificate Authority (CA)** signs certificates binding a public key to an identity (domain, server, person). Trust chains run **root CA → intermediate CA → leaf (end-entity) cert**. Your browser ships with trusted roots; TLS works because that chain validates.
- **Key management** — keys have a lifecycle: generate, store, rotate, revoke, destroy. Most real-world crypto failures are key-management failures (keys in GitHub repos, hardcoded in apps, never rotated), not broken math.
- **Encryption by data state**:
  - **At rest** — disk/database (BitLocker, LUKS, TDE)
  - **In transit** — TLS/HTTPS, IPsec VPN, SSH
  - **In use** — data being processed in memory (confidential computing / secure enclaves)

---

## Why a SOC analyst cares

You will rarely *implement* crypto, but you will **detect its misuse every single shift**:

1. **Attackers hide inside encryption.** Most C2 (command-and-control) traffic today is TLS. You can't read the payloads, so you detect via metadata: unusual destinations, self-signed certs, rare JA3/JA3S fingerprints, beaconing intervals.
2. **Downgrade attacks are a real alert category.** Forcing a connection down to TLS 1.0/1.1 or a weak cipher suite (DES, RC4, NULL) is a classic on-path attack move — and a misconfiguration smell.
3. **Rogue and lookalike certificates** are how phishing sites get the padlock. Certificate Transparency (CT) logs let you spot certs minted for domains that imitate your organization.
4. **Password triage.** When you see a leaked credential dump, the hash format tells you how fast attackers can crack it — MD5/SHA-1 = minutes, bcrypt/Argon2 = far slower. That changes incident severity.
5. **Expired/mismatched certs** cause outages and train users to click through warnings — both a security and an operations issue you'll see in tickets.

---

## Detection angles (blue team)

| Signal | Where you see it | What it might mean |
|---|---|---|
| TLS 1.0/1.1 or weak cipher negotiated | Zeek/Suricata TLS logs, WAF, load balancer logs | Downgrade attempt or legacy misconfiguration |
| Self-signed cert on an outbound connection | Proxy/TLS metadata, JA3/JA3S | Possible C2 channel or unauthorized tool |
| New cert issued for a lookalike domain (e.g. `paypa1.com`) | CT log monitoring (crt.sh, CertStream) | Phishing infrastructure being staged |
| Expired cert / hostname mismatch spikes | Service monitoring, ticket queue | Ops issue — but also a MITM indicator if sudden |
| Exposed private keys or `.pfx`/`.pem` in repos, shares, email | DLP, code scanning, EDR file events | Key compromise — rotate immediately |
| Sudden volume of outbound encrypted traffic to rare ASNs | NetFlow/proxy | Data exfiltration over TLS |
| Unusual new SSH host keys / authorized_keys changes | Syslog, Wazuh FIM on Linux hosts | Persistence or MITM |

**Wazuh tie-in:** your home lab manager can run **FIM (File Integrity Monitoring)** on `/etc/ssl/` and application config directories to catch unauthorized certificate/key file changes, and its SCA (Security Configuration Assessment) policies flag weak TLS versions on Linux services.

---

## Hands-on check (optional, 10 minutes)

On **LNX-SRV01 (192.168.1.150)**, check which TLS versions a local service offers:

```bash
# Check the TLS/cipher support of the Wazuh dashboard or any local service
nmap --script ssl-enum-ciphers -p 443 <target-ip>

# Or test directly with openssl (replace host:port)
openssl s_client -connect 192.168.1.150:443 -tls1_2
```

> **Execute and record your output here** — note the protocol versions and cipher suites reported. Anything at TLS 1.0/1.1? That's a finding you could raise in a real environment.

---

## Mini quiz

**Q1.** A web server needs to encrypt its full database at rest. Symmetric or asymmetric — and why?

<details><summary>Answer</summary>Symmetric (e.g., AES-256 via TDE or disk encryption). It's fast enough for bulk data. Asymmetric crypto is too slow for bulk encryption — it's used for key exchange and signatures.</details>

**Q2.** You find a credential dump where passwords are hashed with unsalted MD5. Why is that critical, and what should have been used?

<details><summary>Answer</summary>Unsalted MD5 is fast and vulnerable to rainbow-table/GPU cracking, so attackers recover plaintext passwords in minutes. Passwords should be stored with a slow, salted hashing function like bcrypt, scrypt, or Argon2.</details>

**Q3.** During triage you see outbound TLS to a rare foreign IP using a self-signed certificate, in steady 60-second intervals. Why is this suspicious even though you can't decrypt the payload?

<details><summary>Answer</summary>Metadata alone is enough: self-signed certs + regular beaconing intervals + rare destination are classic C2 indicators. You escalate based on JA3/JA3S fingerprinting, destination reputation, and timing patterns — payload decryption isn't required for detection.</details>

---

*Next: Day 22 — secure application development & data protection (implementation domain continues). Day 24 = Wazuh lab step 6: custom alerting rules.*
