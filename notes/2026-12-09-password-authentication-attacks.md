# Day 7 — Password & Authentication Attacks (Blue-Team Note)

**Domain:** Security+ SY0-701 — Domain 1: General Security Concepts / Threats, Vulnerabilities & Mitigations
**Audience:** Aspiring Tier 1 SOC Analyst
**Date:** 2026-12-09

---

## 1. What it is

Authentication attacks target the moment a user proves who they are. Instead of breaking encryption, attackers abuse the *process*: they guess, replay, steal, or trick their way past the login prompt. The four patterns every SOC analyst must recognize on sight:

| Attack | How it works | Signature |
|---|---|---|
| **Brute force** | Many password guesses against **one** account | Many failed logons for a single user, then possibly a success |
| **Password spraying** | **One** common password (e.g. `Harmattan2026!`) tried against **many** accounts | Failed logons spread across many users from one/few sources |
| **Credential stuffing** | Breached username:password pairs replayed from a leak | High failure rate, login attempts from unusual geographies/ASNs, bot-like velocity |
| **MFA fatigue (push bombing)** | Repeated push notifications until the user taps "Approve" | Multiple MFA prompts in minutes, often followed by an approval outside work hours |

Related ideas for the exam: **dictionary attacks**, **pass-the-hash** (reusing a stolen NTLM hash — no password needed), and **downgrade attacks** (forcing a weaker auth protocol like NTLMv1 or basic auth).

---

## 2. Why a SOC analyst cares

- **Identity is the new perimeter.** Most breaches in incident reports begin with valid credentials, not malware. If you can spot an auth anomaly, you catch intrusions at the *front door*.
- **Tier 1 owns the first verdict.** "Is this login malicious or a locked-out user?" is one of the most common triage questions you will answer on shift.
- **Spraying and stuffing look like noise** — a low trickle of failures across hundreds of accounts. Dashboards tuned only for "many failures on one account" (classic lockout rules) will never fire on them.

---

## 3. Detection angle

**Key Windows Event IDs (Security log):**
- `4624` — successful logon (check *Logon Type*: 3 = network, 10 = RDP, 2 = interactive)
- `4625` — failed logon (check *Status/SubStatus* codes: `0xC0000064` = user doesn't exist, `0xC000006A` = bad password)
- `4740` — account lockout
- `4770`/`4771` — Kerberos TGT activity (4768/4771 failures can reveal spraying against Kerberos)

**Practical detection ideas:**

1. **Password spraying:** count distinct *target usernames* per source IP over 10–15 min. > N distinct accounts with `4625` from one source = alert.
2. **Credential stuffing:** alert on login attempts where the source ASN/geography has never been seen for that user, or where failure rate for a single source exceeds ~70%.
3. **MFA fatigue:** alert on > 3 push prompts per user per 10 minutes, or any approval within 2 minutes of a burst of denials.
4. **Impossible travel:** two successful `4624`s for one user from distant locations inside a physically impossible time window.
5. **Off-hours baseline:** successful logon for an account that has never authenticated between 00:00–05:00 local time before.

**Triage questions to ask before escalating:**
1. Is the failure pattern many-passwords-one-account, or one-password-many-accounts?
2. Did a `4624` (success) follow the failure burst? From the same source?
3. Does the source IP appear in threat-intel lists or a VPN/Tor exit-node list?
4. Has the user been contacted? Do they recognize the activity?
5. Are MFA logs (Entra ID / Okta / Duo) showing prompts the user denies initiating?

> Lab tie-in: once your Wazuh lab (Days 4, 8+) is forwarding Windows Security logs, Event `4625` bursts on WIN-WS01 are exactly what you'll simulate and detect.

---

## 4. Mini quiz

**Q1.** An alert shows 300 failed logons in 15 minutes — but spread across 280 *different* usernames, all from one IP, all trying the password `Welcome123`. What attack is this, and why did the lockout policy not stop it?

**Q2.** Which two Windows Event IDs do you correlate to confirm that a brute-force burst actually ended in a successful compromise?

**Q3.** A user approves an MFA push at 02:40 after denying seven prompts in the previous ten minutes. Name the attack pattern and your first two response actions as the Tier 1 analyst.

<details>
<summary><b>Answers</b></summary>

1. **Password spraying.** Lockout policies trigger per-account (e.g., 5 failures → lock), so one guess per account stays under every threshold while the attacker still tests the whole directory.
2. **`4625`** (failed logon) followed by **`4624`** (successful logon) for the same account — ideally from the same source IP and with a suspicious logon type (3 or 10).
3. **MFA fatigue / push bombing.** First actions: (a) treat the session as compromised — revoke the user's sessions/refresh tokens and force a credential reset; (b) pull the sign-in logs for the source IP and device, and check what the session accessed before containment.
</details>

---

## 5. One thing to do today

Open a free Microsoft Entra ID (Azure AD) trial or your TryHackMe/BTLO account and find the sign-in log view. Filter for failed sign-ins and practice telling the difference between a spraying pattern and a brute-force pattern by eye. Ten minutes of looking at real auth logs beats an hour of reading about them.

---

*Next up — Day 8 (tomorrow) is a lab day: adding the Windows agent (WIN-WS01) to the Wazuh manager.*
