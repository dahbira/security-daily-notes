# Wazuh Home SOC Lab — Step 3: Sysmon on WIN-WS01, Wired into Wazuh

**Date:** 2026-12-19 · **Lab day:** 12 of rotation · **Target:** WIN-WS01 (192.168.1.114) → manager LNX-SRV01 (192.168.1.150)
**Environment:** VirtualBox lab, 192.168.1.0/24

> **Lab rule:** Nothing in this file claims a result you have not produced. Everywhere you see `>>> RECORD YOUR OUTPUT HERE`, run the step yourself and paste what you actually saw. Your pasted output is your evidence — that habit *is* the SOC job.

**Prerequisite:** Lab Step 2 complete — Wazuh agent installed on WIN-WS01, showing **Active** on the manager, and you have seen at least one real event (failed logon) arrive in `alerts.log`.

---

## 1. What we are doing and why

Right now Wazuh collects the standard Windows channels (Security, System, Application). Useful — but **blind where attackers actually live**. Default Windows logging does not reliably give you the **full command line of every process started**, the **network connections each process makes**, or **DNS queries per process**. That is exactly the telemetry you need to spot living-off-the-land abuse (Day 10's note): `powershell.exe -enc ...`, `rundll32` calling out to an IP, `certutil` downloading a payload.

**Sysmon (System Monitor)** is Microsoft's free Sysinternals driver that logs rich, structured events to its own channel: `Microsoft-Windows-Sysmon/Operational`. Today we:

1. Install Sysmon on WIN-WS01 with the community-standard **SwiftOnSecurity config** (sensible signal-to-noise out of the box).
2. Generate test activity and confirm Sysmon events exist locally.
3. Point the Wazuh agent at the Sysmon channel so events flow to LNX-SRV01.
4. Verify end-to-end in the dashboard.

**Why a SOC analyst cares:** nearly every detection rule you will ever read or write in a SIEM (Splunk, Sentinel, Elastic, Wazuh) assumes Sysmon-class telemetry: process name + command line + parent process + hashes + network/DNS context. "Enable process creation logging with command line" is one of the first hardening/detection recommendations in any blue-team playbook.

**Key Sysmon event IDs to memorize (interview favorite):**

| Event ID | What it logs | SOC use case |
|---|---|---|
| 1 | Process creation (cmdline, parent, hashes) | Detect suspicious command lines, LOLBins, parent/child anomalies |
| 3 | Network connection (per process) | Which process talked to that IP — C2 hunting |
| 7 | Image (DLL/driver) load | Malicious DLL sideloading |
| 8 | CreateRemoteThread | Process injection |
| 11 | FileCreate | Payload dropped to disk |
| 12–14 | Registry events | Persistence via Run keys |
| 15 | FileCreateStreamHash | Alternate Data Streams (hidden payloads) |
| 22 | DNS query (per process) | Which process resolved the bad domain |
| 23 | FileDelete (archived) | Anti-forensics / attacker cleanup |
| 26 | FileDeleteDetected | Deletion without archiving |

## 2. Pre-flight check (manager side)

On LNX-SRV01, confirm the agent is still healthy before you change anything on the endpoint:

```bash
sudo /var/ossec/bin/agent_control -l
```

**Pass criteria:** `WIN-WS01 ... Active`. Also confirm Wazuh ships Sysmon detection content (it does — rules exist for Sysmon event types):

```bash
sudo grep -rl -i sysmon /var/ossec/ruleset/rules/ | head
```

**Pass criteria:** at least one ruleset file mentions sysmon. That means once the agent forwards the channel, the manager already knows how to classify it.

```
>>> RECORD YOUR OUTPUT HERE (both checks)
```

## 3. Download Sysmon and the config on WIN-WS01

Open **PowerShell as Administrator** on WIN-WS01:

```powershell
cd $env:TEMP
Invoke-WebRequest -Uri https://download.sysinternals.com/files/Sysmon.zip -OutFile Sysmon.zip
Expand-Archive .\Sysmon.zip -DestinationPath .\Sysmon -Force
Invoke-WebRequest -Uri https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml -OutFile .\Sysmon\sysmonconfig-export.xml
Get-ChildItem .\Sysmon
```

**Pass criteria:** the Sysmon folder contains `Sysmon64.exe`, `Sysmon.exe`, `Eula.txt`, and your downloaded `sysmonconfig-export.xml`.

```
>>> RECORD YOUR OUTPUT HERE (Get-ChildItem listing)
```

## 4. Install Sysmon with the SwiftOnSecurity config

Still elevated, from the Sysmon folder:

```powershell
cd .\Sysmon
.\Sysmon64.exe -accepteula -i .\sysmonconfig-export.xml
```

Flags: `-accepteula` accepts the license silently; `-i <config>` installs using that config. On a 64-bit VM use `Sysmon64.exe` (use `Sysmon.exe` only for 32-bit).

**Check 1 — service installed and running:**
```powershell
Get-Service Sysmon64
```
Expected: `Status: Running`.

**Check 2 — the log channel exists:**
```powershell
Get-WinEvent -ListLog Microsoft-Windows-Sysmon/Operational
```
Expected: the channel is listed with `IsEnabled: True`.

```
>>> RECORD YOUR OUTPUT HERE (service status + channel listing)
```

## 5. Prove Sysmon is logging — generate benign test events

Don't wire anything into the SIEM until you've seen Sysmon events locally. Generate three harmless actions:

```powershell
# (a) Process creation -> Event ID 1
Start-Process notepad.exe; Start-Sleep 2; Stop-Process -Name notepad

# (b) DNS query -> Event ID 22
nslookup example.com | Out-Null

# (c) Network connection -> Event ID 3 (already covered by b, but any outbound connection counts)
```

Now read them back:

```powershell
Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational -MaxEvents 10 |
  Select-Object TimeCreated, Id, @{n='Message';e={$_.Message.Substring(0,[Math]::Min(180,$_.Message.Length))}} |
  Format-List
```

**Pass criteria:** you see an **Event ID 1** whose message includes `Image: ...\notepad.exe` and `CommandLine`, plus an **Event ID 22** for `example.com`. Note that Event 1 also records `ParentImage` and file `Hashes` — that's the gold attackers can't easily hide.

```
>>> RECORD YOUR OUTPUT HERE (paste the notepad Event ID 1 and the DNS Event ID 22)
```

## 6. Wire the Sysmon channel into the Wazuh agent

The agent only forwards channels listed in its config. Edit `C:\Program Files (x86)\ossec-agent\ossec.conf` (elevated Notepad or PowerShell) and add this block inside the `<ossec_config>` section, next to the existing `<localfile>` entries:

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

Then restart the agent service:

```powershell
Restart-Service WazuhSvc
Get-Content "C:\Program Files (x86)\ossec-agent\ossec.log" -Tail 10
```

**Pass criteria:** no XML parse errors in the log; look for a line indicating the agent is analyzing the new channel, e.g. `Analyzing event log: 'Microsoft-Windows-Sysmon/Operational'`. If the log shows an error about the channel name, you have a typo — it is case-sensitive and must match exactly.

```
>>> RECORD YOUR OUTPUT HERE (ossec.log tail)
```

## 7. Manager-side verification (LNX-SRV01)

**Check 1 — Sysmon events arriving in the archive:** generate one more notepad run on WIN-WS01, then on LNX-SRV01:

```bash
sudo grep -i sysmon /var/ossec/logs/archives/archives.json | tail -5
# or, if archives are off, watch alerts live:
sudo tail -f /var/ossec/logs/alerts/alerts.json
```

**Check 2 — dashboard:** on WIN-WS01 browse to `https://192.168.1.150` → your agent → **Events** (or Threat Hunting). Filter for Sysmon data — e.g. search `sysmon` in the filter bar, or filter `rule.groups: sysmon`. You should see process-creation entries for `notepad.exe` with full command line and parent process.

```
>>> RECORD YOUR OUTPUT HERE (one matching archive/alert line + what the dashboard shows)
```

> **Note:** Sysmon is chatty. If archives contain every event, disk usage grows. That's fine for a home lab; in a real SOC you'd tune the config (exclude noisy, trusted processes) — which is exactly why configs like SwiftOnSecurity exist.

## 8. Analyst exercise — read one event like a Tier 1

On WIN-WS01, run one more command worth practicing on (benign but *shaped* like attacker behavior):

```powershell
cmd.exe /c whoami
```

Find the resulting Sysmon Event ID 1 in the dashboard and answer in your notes:

1. What is the `ParentImage`, and why does `cmd.exe` spawning from `powershell.exe` (or Explorer) matter when judging whether a command line is suspicious?
2. Where are the `Hashes`, and how would you use them with a threat-intel lookup (e.g., VirusTotal) during triage?
3. Which MITRE ATT&CK technique family does "user ran whoami after initial access" map to? (Hint: Discovery — T1033 System Owner/User Discovery.)

```
>>> RECORD YOUR ANSWERS HERE
```

## 9. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `Get-Service Sysmon64` → not found | Install failed or wrong binary | Re-run install with `Sysmon64.exe` (64-bit) and check for an error message in the console |
| Channel `Microsoft-Windows-Sysmon/Operational` missing | Sysmon not actually installed | `wevtutil el | findstr /i sysmon`; reinstall if absent |
| ossec.log: error opening the Sysmon channel | Typo in `<location>` (case-sensitive) | Copy the exact name from `Get-WinEvent -ListLog *sysmon*` |
| Agent Active but no sysmon events in dashboard | Service not restarted after ossec.conf edit, or XML malformed | `Restart-Service WazuhSvc`; check ossec.log for parse errors |
| Sysmon installed but almost no events | Config excludes too much (or event only logs on match) | `Sysmon64.exe -c` to dump current config; verify rules loaded |
| Want to change config later | Config is hot-swappable | Edit XML, then `Sysmon64.exe -c newconfig.xml` — no reinstall needed |

Clean-slate option: `.\Sysmon64.exe -u` uninstalls Sysmon completely; reinstall from step 4.

## 10. Wrap-up checklist

- [ ] Manager confirmed agent **Active** + Sysmon rules exist on the manager
- [ ] Sysmon64 installed with SwiftOnSecurity config, service Running
- [ ] Event ID 1 (notepad) + Event ID 22 (example.com) observed locally
- [ ] Sysmon channel added to agent `ossec.conf`, WazuhSvc restarted cleanly
- [ ] Sysmon events visible in manager archives/alerts and in the dashboard
- [ ] Analyst exercise answered in your own words
- [ ] Outputs pasted into the record blocks

**Today's result:** your endpoint now produces process, network, and DNS telemetry with command-line detail, and your SIEM receives it — this is the data set every future lab step (simulated attacks, detection timelines, alerting rules) will build on.
**Next lab day (day 16):** Step 4 — run your **first simulated attack** on WIN-WS01 (safe, local techniques) and watch it light up in Wazuh.

---

*Part of the Security+ SY0-701 daily rotation — threats → architecture → implementation → operations → governance, with a Wazuh home-lab step every 4th day.*
