# Wazuh Home SOC Lab — Step 4: First Simulated Attack on WIN-WS01

**Date:** 2026-12-23 · **Lab day:** 16 of rotation · **Attacker box:** LNX-SRV01 / WIN-WS01 itself · **Target:** WIN-WS01 (192.168.1.114) · **SIEM:** Wazuh manager on LNX-SRV01 (192.168.1.150)
**Environment:** VirtualBox lab, 192.168.1.0/24

> **Lab rule:** Nothing in this file claims a result you have not produced. Everywhere you see `>>> RECORD YOUR OUTPUT HERE`, run the step yourself and paste what you actually saw. Today that matters more than ever — a SOC analyst's job is literally "attacker did X, telemetry showed Y, here is my evidence."

> **Safety / rules of engagement:** Everything today is benign and stays inside your own VirtualBox lab. No real malware, no real phishing, nothing leaves 192.168.1.0/24 except one fetch of `example.com` (a reserved documentation domain). Never run attack simulations against machines or networks you do not own.

**Prerequisites:** Steps 1–3 complete — Wazuh manager running on LNX-SRV01, agent on WIN-WS01 showing **Active**, Sysmon installed with the SwiftOnSecurity config, and Sysmon events confirmed flowing to the manager.

---

## 1. What we are doing and why

Until now you built a *sensor pipeline*. Today you become the attacker for 30 minutes, then flip to the blue side and hunt your own footprints. We run three classic, safe techniques that map directly to what Tier 1 analysts triage every shift:

| # | Simulated technique | ATT&CK mapping | Telemetry it should light up |
|---|---|---|---|
| A | Password brute force (failed logons) | T1110 – Brute Force | Windows Security **4625** (failed logon), Wazuh `authentication_failed` rule group |
| B | Encoded PowerShell command | T1059.001 – PowerShell + T1027 – Obfuscation | Sysmon **Event ID 1** (command line with `-enc`/`-EncodedCommand`) |
| C | Download-cradle-shaped request + discovery commands | T1105 – Ingress Tool Transfer (shape only), T1033 / T1087 – Discovery | Sysmon **Event ID 3** (network connect) + **Event ID 1** (`whoami`, `net user`) |

**Why a SOC analyst cares:** brute force → encoded PowerShell → discovery → download is the skeleton of a huge fraction of real intrusions. If you can generate it, watch it arrive in the SIEM, and explain *which rule fired and why*, you can do Day-1 Tier 1 work — and you can say so in an interview with evidence.

## 2. Pre-flight check

On LNX-SRV01:

```bash
sudo /var/ossec/bin/agent_control -l
sudo tail -5 /var/ossec/logs/archives/archives.json 2>/dev/null || sudo tail -5 /var/ossec/logs/alerts/alerts.json
```

**Pass criteria:** `WIN-WS01 ... Active`, and you can see recent events from it. Also open a second terminal / browser tab with the dashboard at `https://192.168.1.150` → your agent → **Threat Hunting / Events**, ready to search. During the attacks you'll keep one eye on:

```bash
sudo tail -f /var/ossec/logs/alerts/alerts.json
```

```
>>> RECORD YOUR OUTPUT HERE (agent status + last event seen before the attack)
```

## 3. Attack A — Brute force simulation (T1110)

We simulate an attacker on the network hammering a Windows account with wrong passwords. Each attempt writes **Event ID 4625** in WIN-WS01's Security log — the single most common brute-force indicator.

**Option 1 — from LNX-SRV01 against SMB** (most realistic — the noise comes from the network):

```bash
# on LNX-SRV01; repeat 10-15 times with bad passwords
for i in $(seq 1 12); do
  smbclient //192.168.1.114/C$ -U labuser%WrongPass$i -c 'ls' 2>&1 | tail -1
done
```

(If `smbclient` isn't installed: `sudo apt install -y smbclient`. Access-denied errors are the *point* — every failure is a 4625 on the target.)

**Option 2 — from WIN-WS01 itself** (if SMB from Linux gives trouble):

```powershell
# elevated PowerShell on WIN-WS01 — 12 bad logon attempts via runas
1..12 | ForEach-Object {
  Start-Process runas -ArgumentList '/user:labuser cmd.exe' -WindowStyle Hidden
  Start-Sleep -Milliseconds 400
}
```

(Just let each runas fail / close them — the failed credential validation is what generates the 4625s.)

**Blue-side check (do this immediately after):**

On WIN-WS01:
```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 5 |
  Select-Object TimeCreated, Id, Message | Format-List
```

In the dashboard, filter: `rule.groups: "authentication_failed"` (or search `4625`). Note **which Wazuh rule IDs fired** and their **rule levels** — several failures in a short window should escalate from a low-level single-failure rule to a higher-level "multiple failures" rule.

```
>>> RECORD YOUR OUTPUT HERE (local 4625 sample + Wazuh rule IDs/levels that fired)
```

**Analyst note to write down:** what username was targeted, what source IP the attempts came from, and the time span. Those three fields are the start of every brute-force triage ticket.

## 4. Attack B — Encoded PowerShell (T1059.001 / T1027)

Attackers Base64-encode PowerShell to hide intent from casual log review. Defenders see it constantly — and Sysmon catches the full command line.

On WIN-WS01 (normal or elevated PowerShell):

```powershell
# build an encoded command the way attackers do, but the payload is harmless
$cmd = 'Get-Date; whoami'
$b64 = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
Write-Output "Encoded blob: $b64"
powershell.exe -NoProfile -EncodedCommand $b64
```

This is exactly the `-enc` pattern you read about in the Day 10 fileless-malware note — except it prints the date and your username.

**Blue-side check:**

Dashboard → search for `powershell` and look at the Sysmon Event ID 1 entries. Confirm you can see:
- the full `CommandLine` including `-EncodedCommand` and the Base64 blob,
- the `ParentImage` (the PowerShell that launched it),
- the process `Hashes`.

Bonus analyst habit: decode the blob yourself to prove what it did:
```powershell
[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('PASTE_BLOB_HERE'))
```

```
>>> RECORD YOUR OUTPUT HERE (the Sysmon Event 1 command line + what the decoded blob contained)
```

## 5. Attack C — Download-cradle shape + discovery (T1105 shape / T1033 / T1087)

Real intrusions follow initial access with *discovery* ("where am I, who am I, what else is here?") and often a payload download. We simulate the **shape** safely: the only thing downloaded is `example.com`, a reserved documentation page.

On WIN-WS01:

```powershell
# discovery burst — every one of these is a Sysmon Event ID 1
whoami /all
net user
net localgroup administrators
ipconfig /all

# download-cradle SHAPE (benign target — reserved documentation domain)
Invoke-WebRequest -Uri http://example.com -OutFile "$env:TEMP\lab-payload-sim.txt"
Get-Content "$env:TEMP\lab-payload-sim.txt" -TotalCount 5
```

**Blue-side check:**

Dashboard → find:
1. Sysmon **Event ID 1** entries for `whoami.exe`, `net.exe` (x2), `ipconfig.exe` — note how a burst of discovery commands in seconds *looks* different from normal admin work.
2. Sysmon **Event ID 3** (network connection) where `Image: ...\powershell.exe` connects out on port 80 — *"which process made that connection?"* is the C2-hunting question, and Sysmon answers it.

```
>>> RECORD YOUR OUTPUT HERE (one discovery Event 1 + the powershell.exe Event 3 network connect)
```

## 6. Blue-team capstone — build the detection timeline

This is the deliverable that matters. Open your notes and write a timeline of your own attack as if you were handing it to Tier 2:

```
[HH:MM:SS] 12x failed logons (Event 4625) from 192.168.1.150 targeting labuser -> Wazuh rule <id> level <n> (authentication_failed)
[HH:MM:SS] powershell.exe -EncodedCommand <blob> (Sysmon EID 1), parent <parent>, decoded to 'Get-Date; whoami'
[HH:MM:SS] Discovery burst: whoami /all, net user, net localgroup administrators, ipconfig /all (Sysmon EID 1 x4)
[HH:MM:SS] powershell.exe outbound TCP :80 to example.com, file written to %TEMP% (Sysmon EID 3 + EID 1/11)
```

Then answer, in your own words:

1. Which single event would you escalate first if you saw this for real, and why?
2. Which ATT&CK techniques did you observe? (There are at least 5 across T1110, T1059.001, T1027, T1033/T1087, T1105.)
3. Which of these would default Windows logging **without Sysmon** have missed or made much harder? (Hint: command lines and per-process network connections.)

```
>>> RECORD YOUR TIMELINE + ANSWERS HERE
```

## 7. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| No 4625s locally after Option 1 | SMB blocked or filtered | Try Option 2 (runas loop); confirm WIN-WS01 Security log is being forwarded at all (Step 2 evidence) |
| 4625s locally but nothing in Wazuh | Agent not forwarding Security channel, or service stale | `Restart-Service WazuhSvc` on WIN-WS01; re-check agent status on manager |
| No Sysmon events for Attack B/C | Sysmon channel not wired or agent not restarted since Step 3 | Re-verify the `<localfile>` block in `ossec.conf` and check `ossec.log` for the channel name |
| Encoded command errors out | Smart quotes or line-wrap mangled the blob | Rebuild `$b64` in one PowerShell session and run it in the same session |
| Too much noise in dashboard | Sysmon is chatty (expected) | Filter to your attack window with the time picker; search by process name |

## 8. Wrap-up checklist

- [ ] Pre-flight: agent Active, baseline events confirmed
- [ ] Attack A: 12 failed logons generated; 4625s seen locally AND in Wazuh; rule IDs/levels recorded
- [ ] Attack B: encoded PowerShell executed; full command line captured in Sysmon EID 1; blob decoded by hand
- [ ] Attack C: discovery commands + `powershell.exe` network connect (EID 3) found in the dashboard
- [ ] Detection timeline written with timestamps and rule IDs
- [ ] Three capstone questions answered in your own words
- [ ] All outputs pasted into the record blocks

**Today's result:** you've run both sides of a real attack chain — red (safe simulation) and blue (detection + timeline write-up). This *is* the job, at lab scale.
**Next lab day (day 20):** Step 5 — turn today's timeline into a polished **detection write-up** you can publish (screenshots, rule analysis, ATT&CK mapping) — portfolio material for SOC interviews.

---

*Part of the Security+ SY0-701 daily rotation — threats → architecture → implementation → operations → governance, with a Wazuh home-lab step every 4th day.*
