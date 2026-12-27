# Wazuh Home SOC Lab — Step 5: Detection Timeline Write-Up

**Date:** 2026-12-28
**Lab environment:** VirtualBox `192.168.1.0/24` — WIN-WS01 (`192.168.1.114`, Wazuh agent + Sysmon), LNX-SRV01 (`192.168.1.150`, Wazuh all-in-one manager)
**Prerequisites:** Lab steps 1–4 completed (manager installed, Windows agent enrolled, Sysmon logging into Wazuh, first simulated attack executed)
**Time estimate:** 60–90 minutes

---

## Objective

Turn the raw alerts from the step-4 simulated attack into a **minute-by-minute detection timeline** — the single most reusable artifact a SOC analyst produces. You will:

1. Pull the relevant alerts out of the Wazuh manager (dashboard + indexer query).
2. Reconstruct the attack chain in chronological order.
3. Map each detection to MITRE ATT&CK.
4. Write a short, portfolio-ready incident narrative.

> **Honesty rule (same as every lab step):** this is a guide, not a result. Everywhere you see **"execute and record your output here"**, do exactly that. Never paste fabricated timestamps, event IDs, or hostnames into your notes — a hiring manager who runs Wazuh will spot invented output immediately.

---

## Background: why timelines matter

Every alert tells you *something happened*. A timeline tells you *the story of the attack*. Tier-1 analysts are graded on how quickly and accurately they can answer:

- When did it start? (initial access)
- What happened next, and in what order? (execution → discovery → collection → exfil)
- What is the blast radius? (which hosts, which users)
- What evidence supports each claim?

The timeline is also the skeleton of your incident report, your handover note, and your interview story. Treat this write-up as the first entry in your public portfolio.

---

## Part A — Pull the evidence

### A1. Confirm the agent is still active

On LNX-SRV01, get a Wazuh API token and check agent status:

```bash
TOKEN=$(curl -s -u wazuh:wazuh -k -X GET \
  "https://192.168.1.150:55000/security/user/authenticate?raw=true")

curl -s -k -X GET "https://192.168.1.150:55000/agents?pretty=true&select=name,ip,status,lastKeepAlive" \
  -H "Authorization: Bearer $TOKEN"
```

> **Execute and record your output here.** Expected shape: WIN-WS01 (`192.168.1.114`) shows `status: active`. If it shows `disconnected`, restart the agent service on WIN-WS01 (`net stop wazuhsvc && net start wazuhsvc` in an elevated prompt) before continuing.

### A2. Find the attack window in the dashboard

1. Browse to `https://192.168.1.150` and log in.
2. Go to **Threat Hunting → Events**.
3. Set the time picker to the day/time you executed the step-4 simulated attack.
4. Add filters, one at a time, and note what each returns:
   - `agent.name: WIN-WS01`
   - `rule.groups: "authentication_failed"` (brute-force activity, Windows event 4625)
   - `data.win.system.eventID: "1"` (Sysmon process creation)
   - `data.win.system.eventID: "3"` (Sysmon network connection)

> **Execute and record your output here:** for each filter, record the **alert count** and the **earliest + latest timestamp**. This defines your attack window.

### A3. Export the raw alerts from the indexer

Query the Wazuh indexer directly so you have JSON evidence to work from (replace `<indexer-password>` with your admin password from step 1):

```bash
curl -s -k -u admin:<indexer-password> \
  "https://192.168.1.150:9200/wazuh-alerts-*/_search?pretty" \
  -H 'Content-Type: application/json' -d '{
    "size": 50,
    "sort": [{ "timestamp": { "order": "asc" } }],
    "query": {
      "bool": {
        "must": [
          { "match_phrase": { "agent.name": "WIN-WS01" } },
          { "range": { "timestamp": {
              "gte": "<attack-window-start>",
              "lte": "<attack-window-end>" } } }
        ]
      }
    },
    "_source": ["timestamp", "rule.id", "rule.level", "rule.description",
                "rule.mitre.id", "data.win.system.eventID",
                "data.win.eventdata.image", "data.win.eventdata.commandLine",
                "data.win.eventdata.user", "data.win.eventdata.destinationIp"]
  }'
```

> **Execute and record your output here.** Save the JSON to a file (e.g. `attack-evidence-2026-12-2X.json`) — you will attach the most interesting 3–5 alerts to your write-up. If the query returns zero hits, widen the time range and re-check the agent name field.

---

## Part B — Build the timeline

Create a table like the one below and fill it in **only from your evidence**. One row per pivot in the attack. Use UTC consistently (Wazuh timestamps are UTC — note the offset to your local time, WAT = UTC+1).

| # | Timestamp (UTC) | Host | Source (event ID / rule) | What happened | MITRE ATT&CK |
|---|-----------------|------|--------------------------|---------------|--------------|
| 1 | _record here_ | WIN-WS01 | Windows Sec 4625 / Wazuh auth-failure rules | _e.g. repeated failed logons for user X from source Y_ | _record here_ |
| 2 | _record here_ | WIN-WS01 | Sysmon EID 1 | _e.g. powershell.exe spawned with -enc payload_ | _record here_ |
| 3 | _record here_ | WIN-WS01 | Sysmon EID 3 | _e.g. outbound connection from powershell.exe to IP:port_ | _record here_ |
| … | | | | | |

Things to look for while filling it in:

- **Gap analysis:** how much time elapsed between the first failed logon and the encoded PowerShell? In a real SOC this is your detection gap.
- **Parent/child processes:** Sysmon EID 1 records `ParentImage` and `ParentCommandLine` — follow the chain back to its root.
- **Sequence validation:** does the order make sense as an attack story, or is some activity missing (e.g. you see a download but no process that fetched it)? Missing steps = logging blind spots to note.

---

## Part C — Map to MITRE ATT&CK

For each row, assign a technique. Wazuh already tags many rules with `rule.mitre.id` — verify the mapping yourself instead of trusting it blindly. Common mappings for the step-4 attack pattern:

- Brute-force logon attempts → **T1110** (Brute Force)
- Encoded PowerShell → **T1059.001** (Command and Scripting Interpreter: PowerShell), often with **T1027** (Obfuscated Files or Information)
- Download cradle (`Invoke-WebRequest` / `certutil` / `bitsadmin`) → **T1105** (Ingress Tool Transfer)
- Discovery commands (`whoami`, `ipconfig`, `net user`) → **T1033 / T1016 / T1135** family

> **Execute and record here:** look up each technique ID you assign on attack.mitre.org and paste the official technique name next to it. Disagree with a Wazuh mapping? Note why — that discussion point is interview gold.

---

## Part D — Write the narrative

Using your timeline, write 150–250 words in this structure:

1. **Summary** — one sentence: what, where, when, impact.
2. **Attack chain** — the timeline in prose (initial access → execution → discovery → transfer), citing event IDs as evidence.
3. **Detection assessment** — which controls caught which step, and the detection gap you measured.
4. **Recommendations** — 2–3 concrete improvements (e.g. account lockout policy, PowerShell logging/ScriptBlock, egress filtering, a new custom Wazuh rule).

Keep it factual, present tense, no adjectives like "sophisticated". This becomes:

- `detections/2026-12-2X-first-simulated-attack-timeline.md` in your portfolio repo (suggested path — your choice), and
- 3–5 dashboard screenshots (**capture and record them here**: events histogram, the EID 1 alert expanded, the EID 3 alert expanded).

---

## Part E — Verification check

Before you call this lab step done, confirm:

- [ ] Every timeline row cites a real event ID/rule ID from your exported JSON
- [ ] Timestamps are in UTC and internally consistent (no row out of order)
- [ ] Every MITRE mapping was verified against attack.mitre.org
- [ ] The narrative matches the timeline with no claims lacking evidence
- [ ] Screenshots captured and stored with the write-up

> **Record your verification results here.**

---

## Next step (day 24 lab)

**Alerting rules** — you will write a custom Wazuh rule that fires on one specific behavior from this attack (e.g. PowerShell launched with `-enc` / `-e ` in the command line) and verify it triggers on a re-run.

---

## Study cross-links

- Day 5 note: threat actors, attack vectors & IoCs — the IoCs you extracted today (IPs, hashes, command lines) belong in that framework.
- Day 11 note: indicators of malicious activity — your timeline rows are concrete examples of host/network/account indicators.
