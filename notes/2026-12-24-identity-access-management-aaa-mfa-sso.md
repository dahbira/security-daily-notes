# Day 17 — Identity & Access Management: AAA, Authentication Factors, MFA, SSO/Federation, Passwordless

**Domain:** Security+ SY0-701 — Domain 3 (Implementation) · kickoff
**Date:** 2026-12-24
**Lab tie-in:** your Wazuh lab already collects the exact logs this note is about (Windows 4624/4625/4768/4769 on WIN-WS01 via the agent you set up on LNX-SRV01).

---

## 1. What it is

Identity and Access Management (IAM) is the framework of policies and technology that decides **who** (or what) can access **which** resource, **how** they prove it, and **what** they're allowed to do once inside.

The backbone is **AAA**:

| Element | Question it answers | Example protocols/logs |
|---|---|---|
| **Authentication** | Who are you? Prove it. | Passwords, MFA, Kerberos, certificates |
| **Authorization** | What are you allowed to do? | RBAC/ABAC, group membership, ACLs, OAuth scopes |
| **Accounting** | What did you actually do? | RADIUS/TACACS+ accounting, Windows Security log, SIEM |

### Authentication factors
- **Something you know** — password, PIN, passphrase (weakest alone; reusable and phishable)
- **Something you have** — TOTP app, hardware token (FIDO2/YubiKey), smart card, SMS code
- **Something you are** — biometrics (fingerprint, face); measured by FAR (false acceptance) and FRR (false rejection); the crossover point is the **EER**
- **Somewhere you are** — geolocation/geofencing, network location
- **Something you do** — behavioral (typing cadence, mouse movement)

**MFA** = factors from **two different categories**. Two "something you know" items (password + security question) is *not* MFA — it's two single factors stacked.

### SSO and federation
- **SSO** — authenticate once, get a ticket/token reused across services. Kerberos (on-prem AD) is the classic example: the KDC issues a **TGT** (ticket-granting ticket), and the client requests **service tickets** per resource.
- **Federation** — identity trust *across organizations* via a trusted third party (IdP). Key protocols:
  - **SAML** — XML-based assertions, enterprise web SSO
  - **OAuth 2.0** — *authorization* framework (delegated access, "let this app act for me"), not authentication by itself
  - **OpenID Connect (OIDC)** — authentication layer built on top of OAuth 2.0 (ID tokens, JWT)

### Passwordless
Replacing "something you know" entirely with **passkeys (FIDO2/WebAuthn)**: a private key stays on the device, the server holds the public key, and the login is a cryptographic challenge — **phishing-resistant** because there's no shared secret to steal or replay.

---

## 2. Why a SOC analyst cares

Identity is the new perimeter — and the most-attacked one. The majority of breaches still start with **valid accounts** (stolen credentials, MFA fatigue, token theft) rather than exotic exploits. As a Tier 1 analyst:

- Your **highest-volume alerts are identity alerts**: failed logons, impossible travel, MFA anomalies, new token/session creation.
- Brute force vs. password spraying vs. credential stuffing look **different in the logs**, and confusing them leads to wrong escalation:
  - **Brute force** — many failures on *one* account from one source
  - **Spraying** — one/few passwords tried across *many* accounts (deliberately slow to dodge lockout thresholds)
  - **Credential stuffing** — one success/failure pair per account from rotating IPs, sourced from breach dumps
- **MFA fatigue (push bombing)** shows as bursts of push requests followed by a single approval — often outside the user's normal hours.
- In Kerberoasting, an attacker requests service tickets (TGS) for accounts with SPNs and cracks them offline — visible as unusual **4769** volume with RC4 (`0x17`) ticket encryption.
- Federation abuse: a compromised IdP session or stolen refresh token bypasses MFA entirely — watch for token issuance from new ASNs/countries.

---

## 3. Detection angle

**Windows Security log quick reference (your lab already collects these):**

| Event ID | Meaning | What to hunt |
|---|---|---|
| 4624 | Successful logon | Type 3 (network) / Type 10 (RDP) from unusual sources; logon type + workstation name anomalies |
| 4625 | Failed logon | Substatus codes: `0xC000006A` (bad password) vs `0xC0000064` (user doesn't exist) — high % of 64 = enumeration |
| 4768 | TGT requested | Failures across many accounts = spray pattern |
| 4769 | Service ticket requested | Spike + RC4 encryption (`0x17`) = possible Kerberoasting |
| 4740 | Account locked out | Followed by resets = brute-force pressure |
| 4672 | Special privileges assigned | New admin-equivalent logons off-hours |

**Query ideas for your Wazuh/Sysmon lab (try them in the dashboard):**
```
# Password spray shape: many distinct target accounts, one source, 4625 failures
data.win.system.eventID = "4625" AND data.win.eventdata.logonType = "3"
→ aggregate by data.win.eventdata.ipAddress, count distinct targetUserName

# Impossible travel: same user, two successful 4624s from distant IPs within minutes
data.win.system.eventID = "4624" → group by user, compare ipAddress over short window
```

**Rule of thumb for triage:** one failed password is a typo; thirty failures across thirty accounts from one IP is an incident.

---

## 4. Mini quiz

**Q1.** A user authenticates with a password and then answers a security question. Is this MFA? Why or why not?

**Q2.** Your SIEM shows 4625 events where 40 different usernames each failed exactly twice from the same source IP, all within 10 minutes, substatus `0xC000006A`. What attack is this, and why did the attacker use only two tries per account?

**Q3.** What makes FIDO2/passkey authentication phishing-resistant compared with TOTP app codes?

<details>
<summary><strong>Answers</strong></summary>

1. **No.** MFA requires factors from *different* categories. A password and a security question are both "something you know," so this is two single-factor steps, not true MFA — and both can be phished in the same attack.
2. **Password spraying.** The attacker tries a small number of common passwords across many accounts, deliberately staying under the account-lockout threshold (typically 3–5 failures) so no single account locks and the attack blends into normal "typo" noise.
3. There is **no shared secret** to steal: the private key never leaves the user's device, authentication is a per-origin cryptographic challenge, and the response can't be replayed on a lookalike phishing site. TOTP codes, by contrast, can be phished and relayed in real time (e.g., via an AiTM proxy like Evilginx).
</details>

---

*Next (Day 18): Implementation continues — authorization models (RBAC/ABAC), privileged access management, and hardening baselines.*
