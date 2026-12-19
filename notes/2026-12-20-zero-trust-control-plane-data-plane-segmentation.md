# Day 13 — Security Architecture: Zero Trust, Control Plane vs Data Plane, and Segmentation

**Domain:** Security+ SY0-701 — Architecture (Domain 3)
**Date:** 2026-12-20
**Track:** Threats/Attacks domain complete → now starting Architecture

---

## What it is

**Architecture** is where security stops being a list of tools and becomes a *design decision*. Three ideas form the backbone of this domain's opening concepts:

### 1. Perimeter security vs Zero Trust
- **Perimeter (castle-and-moat) model:** everything inside the network is trusted, everything outside is not. VPN in, and you "belong." The problem: once an attacker is inside (phished credential, compromised laptop), lateral movement is nearly free.
- **Zero Trust:** "never trust, always verify." No implicit trust based on network location. Every request — user, device, workload — is authenticated, authorized, and continuously validated. Core building blocks you'll see on the exam and in real SOCs:
  - **Identity as the new perimeter** — strong auth (MFA), device posture checks, least privilege.
  - **Microsegmentation** — the network is carved into small zones; workloads only talk to what they explicitly need.
  - **Policy enforcement points (PEP) / policy decision points (PDP)** — the control-plane machinery that decides *who can do what, from where, on what device, right now*.

### 2. Control plane vs Data plane
- **Data plane:** where traffic actually flows and gets processed — forwarding packets, executing workloads, serving files.
- **Control plane:** where decisions and management happen — routing tables, firewall policy, IAM policy, orchestration (e.g., Kubernetes API server), and the Zero Trust policy engine.
- Why the split matters: if an attacker reaches the control plane, they don't just steal data — they rewrite the rules. Control-plane compromise = game over. That's why management interfaces get jump boxes, dedicated management VLANs, MFA, and heavy logging.

### 3. Network segmentation & cloud responsibility
- **Segmentation:** VLANs, subnets, firewalls, DMZs. The goal is blast-radius containment — a compromised user workstation should not be able to reach the domain controller or the database subnet directly.
- **Screened subnet (DMZ):** public-facing servers (web, mail) live in a zone between external and internal firewalls, so a popped web server isn't automatically an internal foothold.
- **Cloud shared responsibility:** who secures what depends on the service model:
  - **IaaS:** provider secures the physical/virtualization layer; *you* secure OS, apps, data, network config.
  - **PaaS:** provider handles OS/runtime; you secure apps and data.
  - **SaaS:** provider secures nearly everything; you still own identities, access, and data classification.
  - **On-prem / hybrid:** you own it all on-prem; hybrid adds the fun of securing the connections between both worlds.

---

## Why a SOC analyst cares

- **Most escalations hinge on architecture questions.** Is this alert on a user VLAN or a server segment? Is that host internet-facing (DMZ) or internal? The same failed-login alert means very different things depending on *where* it sits.
- **Zero Trust changes what "normal" looks like.** Impossible-travel logins, device-posture failures, and unusual service-to-service calls are exactly the signals identity-centric detection is built on.
- **Control-plane anomalies are top-tier alerts.** A new firewall rule, a new IAM role, a new Kubernetes service account token, a route-table change in a cloud VPC — these are rare, high-impact events. Attackers who get in almost always touch the control plane to persist.
- **Segmentation is your best friend during an incident.** Knowing which segments can talk to which tells you how far an attacker *could* have spread, and where containment (blocking a VLAN, isolating a host) will actually bite.

---

## Detection angle

| Signal | Source | Why it's suspicious |
|---|---|---|
| New or modified firewall/security-group rule, especially "allow any-any" | Firewall/cloud flow logs, change tickets | Attackers open paths for C2 and lateral movement |
| IAM policy/role creation or privilege escalation events | CloudTrail / Entra ID / Okta logs | Control-plane tampering for persistence |
| Authentication from a new device or impossible-travel geo | IdP / ZTNA logs | Stolen credentials bypassing network-based trust |
| East-west traffic between segments that never normally talk | NetFlow, internal firewall, microsegmentation logs | Lateral movement probing |
| Management interface (SSH/RDP/WinRM, k8s API) hit from a user VLAN | Host + network logs | Control plane should only be reachable from admin paths/jump boxes |

**Quick win for your home lab:** once your Wazuh lab is up, check which Windows Firewall profile changes and which new admin-logon events fire on WIN-WS01 — both map directly to the "who touched the control plane" question.

---

## Mini quiz

**Q1.** A company moves from "VPN = trusted" to verifying every request based on identity, device posture, and context. What model is this?
> **A:** Zero Trust. Network location no longer confers trust; every access is authenticated and authorized per-request.

**Q2.** Why is compromise of the control plane considered worse than compromise of a single data-plane host?
> **A:** The control plane governs policy and management. An attacker there can change firewall rules, create accounts/roles, and reroute traffic — affecting the entire environment, not just one host.

**Q3.** In an IaaS deployment, who is responsible for patching the guest OS?
> **A:** The customer. Under shared responsibility, the provider secures the physical and hypervisor layers; the customer secures the OS, applications, and data.

---

*Next: Day 14 — more architecture: cloud concepts, IaC, and infrastructure resilience. Day 16 = Wazuh lab step 4 (first simulated attack on WIN-WS01).*
