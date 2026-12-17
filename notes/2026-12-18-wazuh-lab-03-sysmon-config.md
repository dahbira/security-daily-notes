# Wazuh Home SOC Lab — Step 3: Sysmon Configuration on WIN-WS01

**Date:** 2026-12-18
**Lab step:** 3 of 7 (Sysmon config)
**Topology:** VirtualBox host-only network `192.168.1.0/24` — Wazuh manager: `LNX-SRV01` (`192.168.1.150`) · Endpoint: `WIN-WS01` (`192.168.1.114`)
**Prereqs:** Step 1 (Wazuh manager installed) and Step 2 (Windows agent enrolled and reporting) complete. Verify the agent shows **Active** in the Wazuh dashboard before starting.

> **How to use this log:** every hands-on block is marked **EXECUTE**. Run it yourself and paste your real output into the `Record your output here` sections. Do not copy the expected-output samples into your records as if they were yours — the point of this lab is verifiable evidence of your own work.

---

## Objective

Windows' built-in event logging is too shallow for serious detection work. Sysmon (System Monitor, part of Microsoft Sysinternals) adds high-fidelity telemetry — process creation with full command lines and hashes, network connections, DNS queries, file creation, registry changes, and more — into a dedicated event channel that the Wazuh agent can forward to the manager.

By the end of this step, `WIN-WS01` will:

1. Run Sysmon v15.x with a community-tuned configuration (SwiftOnSecurity baseline).
2. Write events to the `Microsoft-Windows-Sysmon/Operational` log.
3. Have the Wazuh agent collecting that channel so Sysmon events appear in the manager.

---

## Part 1 — Download and install Sysmon (EXECUTE)

On **WIN-WS01**, open an elevated PowerShell (Run as Administrator):

```powershell
# Download Sysmon from the official Microsoft source
Invoke-WebRequest -Uri "https://download.sysinternals.com/files/Sysmon.zip" -OutFile "$env:TEMP\Sysmon.zip"
Expand-Archive "$env:TEMP\Sysmon.zip" -DestinationPath "C:\Sysmon"

# Download the widely used SwiftOnSecurity baseline config
Invoke-WebRequest -Uri "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml" -OutFile "C:\Sysmon\sysmonconfig.xml"
```

Install Sysmon with the config (accept the EULA flag):

```powershell
C:\Sysmon\Sysmon64.exe -accepteula -i C:\Sysmon\sysmonconfig.xml
```

**Expected output (sample — yours will show the current version):**

```
System Monitor v15.x - System activity monitor
By Mark Russinovich and Thomas Garnier
Copyright (C) 2014-2024 Microsoft Corporation
Using libxml2. libxml2 is Copyright (C) 1998-2012 Daniel Veillard. All Rights Reserved.
Sysmon64 installed.
SysmonDrv installed.
Starting SysmonDrv.
SysmonDrv started.
Starting Sysmon64..
Sysmon64 started.
```

**Record your output here:**

```
<paste your actual install output>
```

## Part 2 — Verify Sysmon is running and logging (EXECUTE)

```powershell
# 1. Service and driver state
Get-Service Sysmon64
Get-Service SysmonDrv

# 2. Confirm the event channel exists and is receiving events
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 5 |
  Format-Table TimeCreated, Id, Message -AutoSize
```

**Expected result:** both services `Running`; the second command returns recent events. Note the Event IDs — you should already see **Event ID 1** (Process Create) entries for normal system activity.

**Record your output here:**

```
<paste service status and a few sample events>
```

## Part 3 — Point the Wazuh agent at the Sysmon channel (EXECUTE)

The Wazuh agent does **not** collect the Sysmon channel by default. Edit `C:\Program Files (x86)\ossec-agent\ossec.conf` and add this block inside the `<ossec_config>` section (near the existing `<localfile>` entries):

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

Then restart the agent from an elevated PowerShell:

```powershell
Restart-Service wazuh-agent
```

**Verify the restart:**

```powershell
Get-Service wazuh-agent
# Expected: Status = Running
```

**Record your output here:**

```
<paste service status after restart>
```

## Part 4 — End-to-end verification: generate a test event and find it in Wazuh (EXECUTE)

1. On WIN-WS01, generate a distinctive process-creation event:

```powershell
whoami.exe
```

2. On **LNX-SRV01** (the Wazuh manager, `192.168.1.150`), check that the event arrived. If `logall_json` is enabled in `/var/ossec/etc/ossec.conf`, search the archives:

```bash
sudo grep -i "whoami" /var/ossec/logs/archives/archives.json | tail -n 5
```

Otherwise watch the live alert stream in the Wazuh dashboard: **Threat Hunting → Events**, filter by agent `WIN-WS01` and search for `whoami`.

**Expected result:** a Sysmon Event ID 1 record for `whoami.exe` attributed to WIN-WS01, visible within ~a minute. Default Wazuh rules (e.g., rule group `sysmon`) will classify common Sysmon event IDs; the raw event should be visible regardless of whether it triggers an alert.

**Record your output here (event JSON snippet or dashboard screenshot reference):**

```
<paste the matching log line / describe what you found>
```

---

## Verification checklist

- [ ] `Sysmon64` and `SysmonDrv` services running on WIN-WS01
- [ ] Sysmon Operational log contains Event ID 1 entries
- [ ] `ossec.conf` contains the Sysmon `<localfile>` block
- [ ] wazuh-agent service restarted and running
- [ ] `whoami.exe` test event visible in Wazuh manager (archives or dashboard)
- [ ] All "Record your output here" sections filled with **your** real output

## Troubleshooting notes

- **Sysmon install fails with "config file error":** re-download the config — a partially downloaded XML is the usual cause.
- **Channel empty:** run `wevtutil gl Microsoft-Windows-Sysmon/Operational` to confirm the log is enabled; if SysmonDrv failed to start, reinstall with `-u` then `-i` again.
- **Events on the endpoint but nothing in Wazuh:** check `C:\Program Files (x86)\ossec-agent\ossec.log` for channel subscription errors, and confirm the agent is still connected: `sudo /var/ossec/bin/agent_control -l` on LNX-SRV01 should list WIN-WS01 as **Active**.
- **Events arrive but you expected alerts:** most Sysmon telemetry is informational by default. Custom detection rules come in Step 6 (alerting rules) — today is about collection, not alerting.

## What this sets up

Step 4 (first simulated attack) will rely on Sysmon Event ID 1 (process creation) and Event ID 3 (network connection) to give you the detection timeline. If collection is not verified today, do not proceed to Step 4.
