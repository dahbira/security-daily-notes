# Day 14 — Cloud & Virtualization Security: VMs, Containers, Serverless, and Resilience

**Domain:** Security+ SY0-701 — Domain 3: Security Architecture
**Date:** 2026-12-21
**Format:** Practical blue-team study note

---

## What it is

Almost every environment you will defend as a SOC analyst is virtualized, cloud-hosted, or both. The core concepts:

- **Virtual machines (VMs):** a hypervisor (Type 1 bare-metal like ESXi/Hyper-V, or Type 2 hosted like VirtualBox/VMware Workstation) carves one physical host into isolated guest machines. Your own home lab (WIN-WS01, LNX-SRV01 on VirtualBox) is Type 2 virtualization.
- **Containers:** Docker/Kubernetes package an app with its dependencies but share the host OS kernel. Lighter and faster than VMs, but isolation is weaker — one kernel to rule them all.
- **Serverless / functions-as-a-service (FaaS):** AWS Lambda, Azure Functions, Cloud Functions. No server to patch — but also no server for your EDR agent to live on. Visibility shifts entirely to cloud logs and API auditing.
- **Infrastructure as Code (IaC):** Terraform, CloudFormation, ARM/Bicep templates define infrastructure in text files. Security win: reviewable, repeatable builds. Security risk: a misconfiguration in a template gets stamped out everywhere, instantly.
- **Availability & resilience:** redundancy (active-active vs. active-passive), capacity planning, load balancing, clustering, and backup types (full, incremental, differential, snapshots) keep services alive when things fail — or when ransomware forces you to restore.

## Why a SOC analyst cares

- **The blast radius question changes shape.** In a VM escape or container breakout, one compromised workload can threaten every neighbor on the host. When triaging an alert on a cloud VM, knowing *what else shares that host/cluster* informs severity.
- **Your telemetry moves.** On-prem you had NetFlow and endpoint agents. In cloud, your gold is **control-plane logs**: AWS CloudTrail, Azure Activity Log, GCP Audit Logs, plus flow logs (VPC Flow Logs / NSG flow logs). A Tier-1 analyst who can read a CloudTrail event is immediately useful.
- **Misconfiguration is the #1 cloud breach cause** — public S3 buckets, open security groups, over-privileged IAM roles, exposed metadata services (169.254.169.254 SSRF attacks steal instance credentials). These show up in logs as *configuration changes*, which are detectable events.
- **Serverless breaks the old playbook.** No host, no agent — detection leans on API call anomalies (a Lambda suddenly enumerating S3 buckets, an IAM role used from an unfamiliar region).
- **IaC drift is a signal.** If running infrastructure no longer matches the template, someone changed it by hand — legitimately (break-glass) or maliciously (persistence). Drift detection alerts deserve real investigation.
- **Snapshots and backups are attack targets.** Ransomware crews delete snapshots and backups first (e.g., `vssadmin delete shadows` on Windows — you saw this in Day 11). Backup-deletion events are a high-severity alert everywhere.

## Detection angle

Concrete things to look for, mapped to your lab and to real SOC work:

1. **Cloud control-plane anomalies**
   - First-time API calls by an identity (`iam:CreateAccessKey`, `ec2:AuthorizeSecurityGroupIngress` opening 0.0.0.0/0).
   - CloudTrail/Activity Log events from impossible geographies or outside business hours.
   - `StopLogging` / `DeleteTrail` / log-group deletion = treat as critical.

2. **Metadata service abuse (SSRF → credential theft)**
   - Web/app logs showing requests to `http://169.254.169.254/latest/meta-data/iam/security-credentials/`.
   - Detection idea: alert on any application process reaching link-local metadata IPs.

3. **Container & hypervisor layer**
   - Container spawning an interactive shell (`docker exec`/`kubectl exec` audit events).
   - New privileged containers, hostPID/hostNetwork flags, or mounted Docker socket (`/var/run/docker.sock`).
   - Hypervisor logs: unexpected VM power-off/snapshot deletion (ransomware precursor).

4. **IaC & config drift**
   - CSPM findings (open ports, public buckets) mapped back to the template that caused them.
   - Alert on manual console changes in environments that are supposed to be Terraform-managed.

5. **Availability attacks & resilience checks**
   - Sudden traffic spikes against load balancers (Layer 7 DDoS), health-check flapping.
   - Backup job failures or deletions — on your Windows lab box: Sysmon/Event ID 4688 for `vssadmin delete shadows` or `wbadmin delete` (both fire under Wazuh's default Windows ruleset).

**Mini lab tie-in (free, no cloud account needed):** on WIN-WS01, open Event Viewer → Security log and find Event 4688 (process creation). Note how a single command line (`vssadmin delete shadows /all /quiet`) is both an administrative action *and* a classic ransomware indicator — same telemetry, context decides.

## Mini quiz

**Q1.** Why does a container breakout generally pose a bigger cross-workload risk than a VM compromise?
**A.** Containers share the host OS kernel, so a kernel-level exploit or breakout exposes every container on that host. VMs are isolated by a hypervisor with separate kernels per guest, making escape harder.

**Q2.** An analyst sees an IAM role that normally only reads from S3 suddenly call `CreateAccessKey` and `AuthorizeSecurityGroupIngress` from an unfamiliar country. Which two cloud-security concepts does this alert touch, and why is control-plane logging the key source?
**A.** Identity/IAM abuse and network misconfiguration-as-attack. There's no endpoint agent on many cloud services, so control-plane audit logs (CloudTrail / Activity Log) are often the *only* place these actions are visible.

**Q3.** Rank these backup types by restore speed for a single full restore: full, incremental, differential — and explain why ransomware crews target snapshots first.
**A.** Fastest: full (one set). Then differential (full + one diff). Slowest: incremental (full + every increment since). Crews delete snapshots/backups early to remove the victim's recovery option and increase pressure to pay; backup-deletion events should page someone immediately.

---

*Security+ exam angle: Domain 3 expects you to distinguish virtualization types, containers vs. VMs, serverless trade-offs, IaC, and resilience concepts (redundancy, capacity planning, backup types). Expect scenario questions like "which control best detects a public S3 bucket" (answer: CSPM / continuous configuration monitoring).*
