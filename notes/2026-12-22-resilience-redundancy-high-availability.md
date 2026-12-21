# Day 15 — Resilience & Redundancy in Secure Architecture (HA vs Fault Tolerance)

**Track:** Security+ SY0-701 — Domain 3: Security Architecture
**Date:** 2026-12-22 | **Type:** Study note (blue-team angle)
**Lab:** No lab step today — Day 16 is Wazuh lab step 4 (first simulated attack). Rest of this week continues the architecture domain.

---

## 1. What it is

Resilience is a system's ability to **keep delivering service despite component failure, attack, or disaster** — and to recover quickly when something does break. Redundancy is the main tool we use to buy resilience: duplicate the components that can fail, so no single failure takes the service down.

The core building blocks:

| Mechanism | What it does | Notes |
|---|---|---|
| **RAID** (disk redundancy) | Spreads/mirrors data across disks so a disk failure ≠ data loss | RAID 1 (mirror), RAID 5 (stripe + parity, survives 1 disk), RAID 6 (survives 2), RAID 10 (mirror + stripe). RAID 0 = striping only, *zero* redundancy. **RAID is not backup.** |
| **Clustering** | Two+ servers act as one; if a node dies, another takes over the workload | Active-active (all nodes serve traffic) vs active-passive (standby node waits for failover). |
| **Load balancing** | Distributes traffic across healthy servers; health checks pull dead nodes out of rotation | Also absorbs traffic spikes and gives you a maintenance window per node. |
| **Power resilience** | UPS (instant battery bridge) → generator (long outages) → redundant PDUs/circuits | UPS alone buys minutes, not hours — its job is clean shutdown or generator handoff. |
| **Geographic dispersal** | Replicates across sites/regions so a site-level event (fire, flood, regional outage) doesn't kill the service | Hot site (ready now), warm site (partial, hours-days), cold site (space + power only). |
| **Backups** | Point-in-time copies enabling recovery after corruption, deletion, ransomware | 3-2-1 rule: 3 copies, 2 media, 1 off-site/offline. Test restores — an untested backup is a rumor. |

**High availability (HA) vs fault tolerance** — the distinction examiners love:

- **HA** minimizes downtime through redundant *components* and failover. A brief interruption during failover is acceptable. Measured in "nines" (99.9% ≈ 8.8h downtime/yr; 99.999% ≈ 5 min/yr).
- **Fault tolerance** means the system continues with **zero interruption** even when a component fails — fully duplicated, often running in lockstep. Expensive, reserved for systems where seconds of downtime are unacceptable.

**The four metrics you must know cold:**

- **MTBF** — mean time between failures (reliability of a component).
- **MTTR** — mean time to repair/recover (how fast you bounce back).
- **RTO** — recovery time objective: how long the service *may* be down (business decision).
- **RPO** — recovery point objective: how much *data loss* is tolerable, i.e., how old your newest backup/replica can be.

---

## 2. Why a SOC analyst cares

1. **Resilience is an availability control — and availability is one-third of the CIA triad.** DDoS, ransomware, and destructive attacks (wipers) are direct attacks on resilience. Understanding the architecture tells you what an attacker would target: the single load balancer, the one domain controller, the untested backup.
2. **Ransomware response is an RPO/RTO conversation.** Whether the business pays, restores, or absorbs the loss depends on backup freshness (RPO) and restore speed (RTO). Analysts who can ask "what's our RPO on this system?" during an incident immediately level up the room.
3. **Failover events look like attacks.** A cluster failover produces the same log signature as a service crash; a load balancer pulling a node looks like a service going dark. Knowing the resilience design prevents mis-triaging redundancy events as incidents — and spotting when a real incident is *disguised* as one.
4. **Single points of failure are detection gaps too.** If all logs flow through one forwarder or one syslog collector, an attacker (or a crash) blinds the SOC in one move.

## 3. Detection angle

Resilience components generate high-signal telemetry — wire them into your SIEM:

- **RAID/storage:** disk failure and "degraded array" alerts from RAID controllers and OS storage logs. A *sudden burst* of disk errors or mass file rewrites is also a classic ransomware precursor.
- **Cluster/failover:** cluster service events (e.g., Windows Failover Cluster event IDs 1135, 1177, 1205) — repeated node evictions can mean an attacker is disrupting services or a misconfiguration is causing split-brain.
- **Load balancer health checks:** flapping nodes (repeated up/down) indicate instability or an ongoing application-layer attack exhausting backends.
- **Power:** UPS-on-battery events correlate site-wide issues; an unexplained power event at one rack can indicate physical tampering.
- **Backups:** alert on **backup job failures, deleted backup catalogs, and shadow copy deletion** (`vssadmin delete shadows`, `wbadmin delete catalog`, `bcdedit` recovery-disable) — near-universal ransomware behavior. Sysmon Event ID 1 catches the process; forward it to Wazuh (you already have Sysmon in the lab from Day 12).
- **Replication lag:** geographic dispersal only works if replication is current — monitor replica lag as a resilience KPI; a broken replica discovered *during* an incident is a finding, not a control.

**Rule of thumb:** every redundancy mechanism should emit (a) a "I failed over" event and (b) a "I am degraded" state — both belong on a dashboard, not in a log nobody reads.

## 4. Mini quiz

**Q1.** An array must survive the failure of any *two* disks. Which is the minimum RAID level that qualifies?
<details><summary>Answer</summary><b>RAID 6</b> — dual parity tolerates two simultaneous disk failures. RAID 5 tolerates only one; RAID 1/10 tolerate one (or more only if failures hit different mirror pairs, which isn't guaranteed).</details>

**Q2.** A business states: "This service can be down at most 4 hours, and we can lose at most 15 minutes of transactions." Which two metrics do these statements define, and what do they drive?
<details><summary>Answer</summary><b>RTO = 4 hours</b> (drives how fast recovery must complete → hot/warm site and restore-speed decisions) and <b>RPO = 15 minutes</b> (drives backup/replication frequency → e.g., continuous or 15-min log shipping).</details>

**Q3.** During ransomware triage you see `vssadmin.exe delete shadows /all /quiet` execute on a file server moments before mass file renames begin. What is the attacker doing and why does it matter for recovery?
<details><summary>Answer</summary>Deleting <b>Volume Shadow Copies</b> — the local, fast-restore snapshot layer — to <b>destroy easy recovery options</b> before encryption. It matters because recovery now depends on off-box backups (your RPO), which is exactly why shadow-copy deletion should be a high-severity SIEM alert, not just an observation.</details>

---

## Tomorrow (Day 16) — lab preview

Wazuh home SOC lab, step 4: **first simulated attack** on WIN-WS01 (192.168.1.114) — brute-force logons + suspicious PowerShell — and watching the alerts land on the manager at LNX-SRV01 (192.168.1.150). Have both VMs booted and the agent connected.
