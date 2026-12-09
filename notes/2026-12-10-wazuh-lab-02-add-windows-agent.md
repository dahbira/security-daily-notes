# Wazuh Home SOC Lab — Step 2: Add the Windows Agent (WIN-WS01)

**Date:** 2026-12-10 · **Lab day:** 8 of rotation · **Target:** WIN-WS01 (192.168.1.114) → manager LNX-SRV01 (192.168.1.150)
**Environment:** VirtualBox lab, 192.168.1.0/24

> **Lab rule:** Nothing in this file claims a result you have not produced. Everywhere you see `>>> RECORD YOUR OUTPUT HERE`, run the step yourself and paste what you actually saw. Your pasted output is your evidence — that habit *is* the SOC job.

**Prerequisite:** Lab Step 1 complete — Wazuh manager, indexer, and dashboard installed and verified on LNX-SRV01, dashboard reachable at `https://192.168.1.150`.

---

## 1. What we are doing and why

The manager from Step 1 is an empty SOC — it watches nothing. Today we install the **Wazuh agent** on the Windows workstation and enroll it with the manager. After this, every security-relevant event on WIN-WS01 (logons, process creation, file integrity changes, policy misconfigurations) starts flowing to the SIEM you built.

**Why a SOC analyst cares:** agent enrollment is the single most common operational task in endpoint monitoring — EDR/MDR platforms (CrowdStrike, SentinelOne, Defender for Endpoint) all follow the same pattern: install sensor → authenticate to the console → confirm heartbeat → verify telemetry. Learn the pattern once, recognize it everywhere.

**The moving parts (Wazuh 4.x):**

| Piece | Where | Purpose |
|---|---|---|
| `wazuh-agent` MSI | WIN-WS01 | The sensor/service (`WazuhSvc`) |
| Port 1515/TCP | manager | **Enrollment** — agent authenticates and gets its client key |
| Port 1514/TCP | manager | **Event channel** — agent ships logs/alerts here (encrypted, per-agent key) |
| `agent_control` | manager (LNX-SRV01) | CLI to list agents and their status |

## 2. Pre-flight checks on LNX-SRV01 (manager side)

Confirm the manager is actually listening on the two ports the agent needs:

```bash
sudo ss -tlnp | grep -E ':(1514|1515)\b'
sudo systemctl status wazuh-manager --no-pager | head -5
```

**Pass criteria:** 1514 and 1515 show as listening, manager is `active (running)`. If you locked down ufw in Step 1, make sure both ports are allowed from 192.168.1.114:

```bash
sudo ufw status | grep -E '1514|1515'
```

```
>>> RECORD YOUR OUTPUT HERE
```

## 3. Download the Windows agent on WIN-WS01

Open **PowerShell as Administrator** on WIN-WS01 (192.168.1.114). Check the current agent version at <https://documentation.wazuh.com/current/installation-guide/wazuh-agent/wazuh-agent-package-windows.html> and substitute it below — the agent version should match your manager version (`4.12.x` used as the example):

```powershell
Invoke-WebRequest -Uri https://packages.wazuh.com/4.x/windows/wazuh-agent-4.12.0-1.msi -OutFile "$env:TEMP\wazuh-agent.msi"
```

```
>>> RECORD YOUR OUTPUT HERE (or note if you used the browser instead)
```

## 4. Install and enroll in one shot

Still in the elevated PowerShell window, install the MSI **pointing at your manager**:

```powershell
msiexec /i "$env:TEMP\wazuh-agent.msi" /q WAZUH_MANAGER="192.168.1.150" WAZUH_AGENT_NAME="WIN-WS01"
NET START WazuhSvc
```

What each flag does:
- `WAZUH_MANAGER="192.168.1.150"` — written into `ossec.conf`; where the agent enrolls (1515) and ships events (1514).
- `WAZUH_AGENT_NAME="WIN-WS01"` — how this endpoint will be labeled in the dashboard. Use clear hostnames; in a real SOC sloppy agent naming makes triage miserable.
- `NET START WazuhSvc` — starts the agent service; on first start it auto-enrolls with the manager and receives its client key (`client.keys`).

```
>>> RECORD YOUR OUTPUT HERE (msiexec exit + NET START result)
```

## 5. Agent-side verification (WIN-WS01)

**Check 1 — service running:**
```powershell
Get-Service WazuhSvc
```
Expected: `Status: Running`.

**Check 2 — the agent log says it connected:**
```powershell
Get-Content "C:\Program Files (x86)\ossec-agent\ossec.log" -Tail 20
```
Look for lines like:
```
INFO: Connected to the server (192.168.1.150:1514/tcp)
INFO: Valid key received. Requesting connection...
INFO: (4102): Connected to the server...
```
"Connected to the server" is the money line. If you see `Unable to connect to '192.168.1.150'`, jump to the troubleshooting table.

**Check 3 — enrollment wrote a key:**
```powershell
Get-Content "C:\Program Files (x86)\ossec-agent\client.keys"
```
Expected: one line — `001 WIN-WS01 any <key>`. This is the symmetric key that authenticates and encrypts this agent's traffic. **Treat it as a credential; never paste it into a ticket or a repo.**

```
>>> RECORD YOUR OUTPUT HERE (redact the key material itself from client.keys)
```

## 6. Manager-side verification (LNX-SRV01)

**Check 1 — agent is registered and Active:**
```bash
sudo /var/ossec/bin/agent_control -l
```
Expected output pattern:
```
Wazuh agent_control. List of available agents:
   ID: 001, Name: WIN-WS01, IP: any, Active
```
`Active` — not `Disconnected`, not `Never connected` — is the goal.

**Check 2 — agent details:**
```bash
sudo /var/ossec/bin/agent_control -i 001
```
Expected: OS string matching your Windows version, manager keep-alive timestamps, and the agent version.

```
>>> RECORD YOUR OUTPUT HERE (both checks)
```

**Check 3 — the dashboard:** on WIN-WS01 browse to `https://192.168.1.150` → **Endpoints Summary** (or Agents). You should see `WIN-WS01` in **Active** state. Click into it: Wazuh is already running **Security Configuration Assessment (SCA)** — a CIS-style policy scan — and **Syscheck (FIM)** out of the box. Note the initial SCA score; failing checks there are your first "alerts worth triaging."

```
>>> RECORD HERE: agent status shown in dashboard + initial SCA pass/fail count
```

## 7. Prove telemetry is flowing — force one event

Don't trust a green "Active" badge; generate an event and watch it arrive.

1. On WIN-WS01, deliberately trigger a Windows security event — easiest: attempt a **failed logon**. Lock the machine and mistype the password once, then log in correctly.
2. On LNX-SRV01, watch the alert archive:

```bash
sudo tail -f /var/ossec/logs/alerts/alerts.log
```

You should see authentication-failure events referencing WIN-WS01 (rule groups like `win_authentication_failed`, Windows EventID 4625). Ctrl+C to stop tailing.

```
>>> RECORD YOUR OUTPUT HERE (paste the matching alert block — this is your first real detection)
```

This is the full SOC loop in miniature: **event on endpoint → agent → manager → rule engine → alert.** Everything else in this lab series just makes that loop smarter.

## 8. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Agent log: `Unable to connect to 192.168.1.150` | Firewall on manager, wrong IP, or manager not listening | Recheck step 2 (`ss`, `ufw`); `ping 192.168.1.150` from WIN-WS01 |
| Agent stuck "Never connected" | Enrollment (1515) blocked while 1514 allowed | Both ports must be open; enrollment happens on 1515 |
| Duplicate agent name error | A previous failed install left a registration | On manager: `sudo /var/ossec/bin/manage_agents` → remove old entry, then restart agent on WIN-WS01 |
| Service won't start | Bad `ossec.conf` (e.g., typo'd manager IP) | Edit `C:\Program Files (x86)\ossec-agent\ossec.conf`, fix `<address>`, `NET STOP WazuhSvc` / `NET START WazuhSvc` |
| Agent Active but zero events | Manager ingesting but no dashboard refresh | Wait 1–2 min, hard-refresh dashboard; check `sudo tail -f /var/ossec/logs/archives/archives.log` on the manager |

Clean-slate option on WIN-WS01: uninstall via "Add or remove programs" → Wazuh Agent, delete `C:\Program Files (x86)\ossec-agent`, reinstall from step 4.

## 9. Wrap-up checklist

- [ ] Manager listening on 1514/1515 before starting
- [ ] Agent installed with `WAZUH_MANAGER` + `WAZUH_AGENT_NAME`, service running
- [ ] Agent log shows "Connected to the server"
- [ ] `agent_control -l` on the manager shows WIN-WS01 **Active**
- [ ] Dashboard shows the endpoint with SCA results
- [ ] One real failed-logon event observed in `alerts.log`
- [ ] Outputs pasted into the record blocks (keys redacted)

**Today's result:** your SOC is no longer empty — one endpoint is enrolled, keyed, and shipping events.
**Next lab day (day 12):** Step 3 — deploy **Sysmon** on WIN-WS01 with a community config (SwiftOnSecurity) and wire its Operational log into the Wazuh agent so you capture process creation, network connections, and more with rich detail.

---

*Part of the Security+ SY0-701 daily rotation — threats → architecture → implementation → operations → governance, with a Wazuh home-lab step every 4th day.*
