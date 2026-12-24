# Day 18 — Authorization Models & Account Hardening (RBAC vs ABAC, Least Privilege, PAM, Secure Baselines)

**Domain:** Security+ SY0-701 — Implementation
**Date:** 2026-12-25
**Type:** Study note (blue-team angle)

---

## 1. What it is

Authentication answers *"who are you?"* — authorization answers *"what are you allowed to do?"*. Day 17 covered identity and authentication; today is the other half of access control.

**Authorization models** define how permissions get assigned:

| Model | How it works | Strengths | Weaknesses |
|---|---|---|---|
| **RBAC** (Role-Based Access Control) | Permissions attach to *roles* (e.g. `SOC-Analyst-L1`, `HR-Manager`); users are assigned to roles | Simple, auditable, easy to onboard/offboard | "Role explosion" in big orgs; coarse-grained |
| **ABAC** (Attribute-Based Access Control) | Decisions from *attributes*: user dept, device health, time of day, location, data sensitivity | Fine-grained, context-aware (zero-trust friendly) | Complex to design and troubleshoot |
| **MAC** (Mandatory Access Control) | System-enforced labels (clearance vs classification: Top Secret > Secret). Users can't override | Strongest; used in government/military | Rigid, expensive to administer |
| **DAC** (Discretionary Access Control) | Resource *owner* decides who gets access (e.g. NTFS folder owner shares it) | Flexible | Users grant too much; hard to audit centrally |
| **Rule-based** | Access via explicit rules/ACLs (firewall rules, time-of-day restrictions) | Precise for systems | Doesn't scale per-user |

**Least privilege:** every account (human or service) gets the *minimum* access needed for its job — nothing more. Related ideas:
- **Need to know** — even with the right clearance, you only see data required for your task.
- **Separation of duties** — no single person can complete a sensitive action alone (e.g. the person who requests a payment can't approve it).
- **Just-in-time (JIT) access** — privileges granted on demand, time-boxed, then automatically revoked.

**Privileged Access Management (PAM):** tooling and process around admin accounts — password vaulting, session recording, JIT elevation, check-out/check-in of credentials, automatic rotation. Examples: CyberArk, BeyondTrust, Delinea; in the cloud: AWS IAM Identity Center temporary credentials, Azure PIM.

**Account hardening / secure baselines:**
- Disable or rename default accounts (`Administrator`, `root` SSH login, `guest`).
- Remove stale accounts (ex-employees, unused service accounts) — *orphaned accounts are a top real-world breach vector.*
- Enforce lockout policies, password/rotation policy per current guidance (NIST SP 800-63B: length over forced rotation for users, but *always* rotate after suspected compromise).
- Service accounts: no interactive login, scoped permissions, managed identities/gMSA where possible, monitored closely.
- Apply vendor/CIS secure baseline images (CIS Benchmarks, Microsoft Security Baselines) instead of hand-hardening each host.

---

## 2. Why a SOC analyst cares

Authorization failures are what turn a foothold into a breach. Most intrusions follow the same arc: compromise a low-privilege account → **privilege escalation** → **lateral movement** using whatever that account can reach. Your detection quality depends on knowing what *normal* authorization looks like:

- **Excessive privilege = bigger blast radius.** A phished user with local admin on every workstation is a very different incident from a phished standard user.
- **Privilege escalation and group changes are high-signal events.** Someone added to `Domain Admins`, a new local admin created, a service account suddenly logging in interactively — these are classic Tier-1 escalation-worthy alerts.
- **PAM logs are gold.** Vault check-outs, JIT elevation requests, and session recordings tell you exactly which admin did what, when — huge for building an incident timeline.
- **Dormant/orphaned accounts** authenticating at 03:00 are near-always malicious. Know the joiner/mover/leaver process so you can spot accounts that should no longer exist.
- **Failed authorization is a detection source**, not noise. Repeated "access denied" on file shares, S3 buckets, or admin consoles often precedes or accompanies an attack (attackers probing what their stolen account can reach).

Exam angle: SY0-701 expects you to *pick the right model for a scenario* (e.g. "contractors only get access during business hours from managed devices" → ABAC) and to know least privilege, separation of duties, and PAM cold.

---

## 3. Detection angle

Concrete things to alert on or hunt for:

1. **Privileged group membership changes**
   - Windows: Event ID **4728/4732/4756** (member added to global/local/universal security-enabled group), **4727/4731/4754** (group created). Alert on additions to `Domain Admins`, `Enterprise Admins`, `Administrators`, `Backup Operators`.
   - Linux: watch `/etc/group` and `/etc/sudoers` modifications; `usermod -aG sudo <user>`.
   - In the lab: Wazuh + Sysmon EID 1 catches `net localgroup administrators attacker /add` as process creation. Query rule: look for `net.exe`, `net1.exe`, or `Add-LocalGroupMember` / `Add-ADGroupMember` in process command lines.

2. **New account creation** — Windows **4720** (account created) + **4732** (added to local admin) in a short window = classic attacker persistence pattern (`net user /add` → `net localgroup administrators /add`).

3. **Service account anomalies** — alert when a service account logs on interactively (logon type 2/10 instead of 5), or from a host it never touches. Build a baseline list of service accounts and their expected hosts.

4. **Privilege escalation tools/techniques** — Sysmon EID 1 for `whoami /priv`, `runas`, `psexec`, `SharpUp`, `winPEAS`; LSASS access (Sysmon EID 10, GrantedAccess `0x1010`/`0x1FFFFF` from non-system processes) for credential dumping after escalation.

5. **After-hours privilege use** — admin actions (4728, 4672 special privileges assigned, sudo usage) outside change windows or business hours. Time-basing is simple and catches real intrusions.

6. **Failed-access storms** — Windows **4656/4663** (handle requested/access attempt on object) or Linux `auditd` `denied` events spiking for one user = enumeration of what a compromised account can reach.

7. **Cloud equivalents** — AWS CloudTrail `AttachUserPolicy`/`AddUserToGroup`/`PutRolePolicy`, Azure AD role assignment changes (`Add member to role`), GCP `SetIamPolicy`. Alert on any path to `AdministratorAccess`/Owner/Editor.

**Quick self-check query (Wazuh/Sysmon lab):**
```
rule.groups: "sysmon" AND data.win.eventdata.commandLine: (*net* AND (*localgroup* OR */add*))
```
Run your Day-16 simulated attack again and confirm the group-change step now shows up in your timeline — that closes the loop between this note and the lab.

---

## 4. Mini quiz

**Q1.** A hospital wants doctors to access patient records only (a) during their shifts, (b) from hospital-managed devices, and (c) for wards they're assigned to. Which authorization model fits best, and why?

**Q2.** You see Event ID 4732 showing user `svc-backup` added to the local `Administrators` group on a file server at 02:41, and `svc-backup` has never logged on interactively before. List two reasons this is high-priority and one immediate containment step.

**Q3.** What is the difference between *least privilege* and *separation of duties*? Give one SOC-relevant example of each failing.

<details>
<summary><strong>Answers</strong></summary>

1. **ABAC.** The decision depends on multiple contextual attributes — time (shift schedule), device posture (managed vs not), and a user/resource attribute (ward assignment). RBAC alone can't express time-of-day or device-health conditions; ABAC (often delivered via a zero-trust/conditional-access policy engine) can.

2. High-priority because: (a) service accounts should never receive interactive admin rights — this is a classic persistence/privilege-escalation move after an attacker steals service account credentials; (b) the 02:41 timestamp is outside normal change/admin windows, and unauthorized group changes are a top indicator of lateral movement preparation. Containment: disable/suspend `svc-backup` and remove it from the group (or isolate the host), then pull 4624/4625 and Sysmon EID 1 around 02:41 to find *who* made the change and from where.

3. **Least privilege** limits *how much* access any single account has (only what the job needs). **Separation of duties** splits a sensitive process across *multiple people* so no one can abuse it alone. Example failures: a helpdesk tech with Domain Admin rights "just in case" (least privilege fail — one phish compromises the domain); a single admin who can both create a vendor account and approve its firewall exception with no second sign-off (separation-of-duties fail — one person can open a backdoor undetected).
</details>

---

## 5. One-line takeaway

Authentication gets attackers a key; **authorization decides how many doors it opens** — so watch every event where a door count changes.
