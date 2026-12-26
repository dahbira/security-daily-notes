# Wazuh Home SOC Lab — Step 5: Detection Timeline Write-Up (Portfolio Piece)

**Date:** 2026-12-27 · **Lab day:** 20 of rotation · **Manager/SIEM:** LNX-SRV01 (192.168.1.150) · **Host under analysis:** WIN-WS01 (192.168.1.114)
**Environment:** VirtualBox lab, 192.168.1.0/24

> **Lab rule:** Nothing in this file claims a result you have not produced. Everywhere you see `>>> RECORD YOUR OUTPUT HERE`, run the step yourself and paste what you actually saw. Today there are no new attacks — the whole job is to turn the telemetry from your day-16 simulated attack into an analyst-grade timeline and write-up.

> **Safety / rules of engagement:** Read-only day. You will query logs and dashboards, not touch the endpoints. If your day-16 attack (Step 4 guide) was never executed, run that first — you cannot write a timeline for an attack that never happened.

**Prerequisites:** Steps 1–4 complete. Wazuh manager + dashboard reachable at `https://192.168.1.150`, agent `WIN-WS01` listed, and the day-16 attack telemetry (failed logons, encoded PowerShell, discovery burst, download-cradle shape) searchable in the dashboard.

---

## 1. What we are doing and why

Real SOC work is half detection, half *documentation*. When an incident closes, someone writes the timeline: what happened, when, on which host, which telemetry proved it, and what should change. Managers skim that document. Interviewers love it.

Today you produce two artifacts:

1. **A detection timeline** — every phase of your day-16 attack reconstructed minute-by-minute from your own Wazuh data, with event IDs, rule IDs, and ATT&CK mappings.
2. **A one-page incident write-up** — the same attack written as a mini post-incident report you can publish on GitHub or a blog. That single document demonstrates SIEM querying, log analysis, ATT&CK literacy, and written communication — four lines of a Tier 1 job description in one artifact.

**Why a SOC analyst cares:** escalation notes, shift handovers, and post-incident reports are all the same skill — an *ordered, evidenced, honest* account of events. Fabricated or sloppy timelines get analysts fired; tight ones get them promoted.

## 2. Pre-flight check

On LNX-SRV01:

```bash
sudo /var/ossec/bin/agent_control -l
systemctl status wazuh-manager --no-pager | head -5
systemctl status wazuh-dashboard --no-pager | head -5
```

**Pass criteria:** manager and dashboard active, `WIN-WS01` listed. Open the dashboard and set the time range to the window of your day-16 attack (the date/time you executed Step 4). Everything today happens inside that window.

```
>>> RECORD YOUR OUTPUT HERE (service status + the exact time window you are analysing)
```

## 3. Pull the raw evidence

### 3a. In the dashboard

Go to **Threat Hunting → Events** (or **Explore → Discover**, depending on version) and run these three searches one at a time. Field names vary slightly between Wazuh versions — if a filter returns nothing, open one raw event from WIN-WS01 and look at its JSON to find the exact field path your version uses.

1. **Brute-force phase** — Windows Security logon failures:

   ```
   agent.name: "WIN-WS01" AND data.win.system.eventID: "4625"
   ```

2. **Encoded PowerShell phase** — Sysmon process creation:

   ```
   agent.name: "WIN-WS01" AND data.win.system.channel: "Microsoft-Windows-Sysmon/Operational" AND data.win.system.eventID: "1"
   ```

   Then narrow with a search for `EncodedCommand` (or `-enc`) in the event text.

3. **Discovery + network phase** — Sysmon network connections:

   ```
   agent.name: "WIN-WS01" AND data.win.system.eventID: "3"
   ```

For each phase, note: **event count, first-seen and last-seen timestamps, and the Wazuh rule IDs/levels** that appear in the `rule` block of matched alerts.

```
>>> RECORD YOUR OUTPUT HERE (per phase: count, first/last timestamps, rule IDs + levels)
```

### 3b. On the manager CLI (cross-check)

The dashboard is your primary tool, but a Tier 1 analyst should be comfortable on the wire too. Cross-check with `jq` against the log files on the manager:

```bash
# alerts.json = alerts above your rule threshold
sudo jq -c 'select(.agent.name=="WIN-WS01") | select(.data.win.system.eventID=="4625") | {ts: .timestamp, rule: .rule.id, level: .rule.level, user: .data.win.eventdata.targetUserName, src: .data.win.eventdata.ipAddress}' \
  /var/ossec/logs/alerts/alerts.json | tail -20
```

```bash
# archives.json = every event (only present if logall_json is enabled)
sudo jq -c 'select(.agent.name=="WIN-WS01") | select(.data.win.system.channel=="Microsoft-Windows-Sysmon/Operational") | {ts: .timestamp, eid: .data.win.system.eventID, image: .data.win.eventdata.image, cmd: .data.win.eventdata.commandLine}' \
  /var/ossec/logs/archives/archives.json 2>/dev/null | tail -20 || echo "archives.json not enabled - use the dashboard instead"
```

(No `jq`? `sudo apt install -y jq`. No `archives.json`? That's normal — it's off by default. Use `alerts.json` plus the dashboard, or optionally set `<logall_json>yes</logall_json>` in `ossec.conf` and restart the manager for full archives going forward.)

```
>>> RECORD YOUR OUTPUT HERE (CLI samples that match what the dashboard showed)
```

## 4. Build the detection timeline

Copy this table into your notes and fill one row per *distinct* event cluster (you do not need a row per 4625 — one row for the burst, with count and span). Keep every timestamp in a single timezone and say which one you used.

| # | Time (state TZ) | Host | Source (channel/log) | Event ID | What happened (evidence) | Wazuh rule ID / level | ATT&CK technique |
|---|---|---|---|---|---|---|---|
| 1 | >>> | WIN-WS01 | Windows Security | 4625 | >>> e.g. 12 failed logons for `labuser` from 192.168.1.150, span mm:ss | >>> | T1110 |
| 2 | >>> | WIN-WS01 | Sysmon Operational | 1 | >>> powershell.exe -EncodedCommand <blob>, parent process >>> | >>> | T1059.001, T1027 |
| 3 | >>> | WIN-WS01 | Sysmon Operational | 1 | >>> discovery burst: whoami /all, net user, net localgroup administrators, ipconfig /all | >>> | T1033, T1087, T1082 |
| 4 | >>> | WIN-WS01 | Sysmon Operational | 3 | >>> powershell.exe outbound TCP :80 to example.com, file written to %TEMP% | >>> | T1105 (shape) |
| 5 | >>> | >>> | >>> | >>> | >>> any extra event YOU found that wasn't scripted (e.g. Sysmon EID 11 file create) | >>> | >>> |

**Row 5 is the analyst test.** If you spot telemetry the lab guide never mentioned, that is exactly the instinct interviewers probe for. Document it even if it turns out benign.

## 5. Write the one-page incident write-up

Create a new markdown file (suggestion: `wazuh-lab-detection-writeup.md` in your own portfolio repo or a blog draft) and fill this skeleton:

```markdown
# Incident Write-Up: Simulated Intrusion on WIN-WS01 (Home Lab)

## Summary
>>> 2-3 sentences: what happened, when, how it was detected, impact (none - controlled lab).

## Scope
>>> Host(s): WIN-WS01 (192.168.1.114). Account(s): labuser. Source: LNX-SRV01 (192.168.1.150).
>>> Window: <date/time - date/time, TZ>.

## Detection timeline
>>> Paste your filled table from section 4.

## Detection analysis
>>> Which control caught each phase (Wazuh rule name/ID, Sysmon config, log source)?
>>> Which single event would you escalate first, and why?
>>> What would default Windows logging (no Sysmon, no Wazuh) have missed?

## MITRE ATT&CK mapping
>>> Technique IDs + one line each on how the technique appeared in telemetry.

## Recommendations
>>> 2-3 concrete, lab-appropriate controls (e.g. account lockout policy + alert on 4625 bursts,
>>> PowerShell Script Block Logging / Constrained Language Mode, egress filtering + proxy logging).

## Lessons learned
>>> What surprised you? What would you tune or investigate next?
```

**Quality bar:** a stranger should be able to reconstruct the incident from your document alone. If any claim lacks an event ID and a timestamp next to it, it doesn't ship.

## 6. Capture evidence (screenshots)

Take and name these screenshots — they live next to the write-up:

| File name | What to capture |
|---|---|
| `01-4625-burst-dashboard.png` | Dashboard filtered to the 4625 window, event histogram visible |
| `02-encoded-powershell-eid1.png` | The Sysmon Event 1 entry showing the full `-EncodedCommand` command line |
| `03-discovery-burst.png` | The discovery-commands cluster |
| `04-powershell-eid3-network.png` | The powershell.exe network connection (Event 3) detail |
| `05-alert-json-detail.png` | One expanded alert showing the `rule` block (ID, level, description) |

Screenshots of *your own* dashboard with *your own* timestamps are worth more than any stock image. Lab IPs are RFC1918 — safe to publish.

## 7. Publish

Commit the write-up + screenshots somewhere public (your GitHub portfolio repo is ideal). Then add one line to your CV/LinkedIn, e.g.:

> "Built a Wazuh + Sysmon home SOC (VirtualBox): simulated brute-force, encoded-PowerShell and discovery activity, then produced a full detection timeline and incident write-up mapped to MITRE ATT&CK (link)."

That single bullet answers "do you have hands-on SIEM experience?" with a link instead of an adjective.

## 8. Verification check (done means done)

- [ ] Timeline has **at least 4 rows** covering all three attack phases, in chronological order
- [ ] Every row has: timestamp (with TZ), host, source channel, event ID, and rule ID/level where applicable
- [ ] At least **5 ATT&CK techniques** mapped
- [ ] Write-up contains Summary, Scope, Timeline, Analysis, Recommendations — no `>>>` placeholders left
- [ ] Row 5 (self-discovered event) attempted; documented even if "nothing extra found"
- [ ] 5 screenshots captured, named, and stored with the write-up
- [ ] Evidence committed/published; CV or LinkedIn line updated

## 9. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Dashboard shows nothing for the attack window | Time picker still on "last 15 minutes", or the attack never ran | Widen the range to the full day-16 date; if truly empty, re-run Step 4 first |
| A field filter like `data.win.system.eventID` returns nothing | Field path differs in your Wazuh version, or events aren't decoded as Windows events | Open any event from WIN-WS01, expand its JSON, and copy the real field path from there |
| `alerts.json` shows no 4625s | Low-level single failures sit below the alert threshold, or the agent was offline then | Check the dashboard (it searches indexed alerts); verify the agent was Active on day 16 |
| `archives.json` missing | `logall_json` disabled (default) | Optional: `<logall_json>yes</logall_json>` in `ossec.conf`, then `sudo systemctl restart wazuh-manager` — only affects events from now on |
| Events out of order / arriving late | Agent buffered events while offline | Sort your timeline by event timestamp, not arrival order; note the delay — that itself is a finding |
| Can't find the EID 3 connection | Sysmon config may not log that connection, or the download failed on day 16 | Check the Sysmon log locally on WIN-WS01 (`Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational -MaxEvents 50`) and record what you honestly find |

## 10. Wrap-up

**Today's result:** you've converted raw telemetry into the two documents that define junior SOC credibility — a precise detection timeline and a publishable incident write-up.
**Next lab day (day 24):** Step 6 — **custom alerting rules**: write and test Wazuh local rules that detect *this exact chain* (frequency rule on 4625 bursts; rule on powershell + `-enc` in the command line) so the next simulation trips YOUR detection, not just the defaults.

---

*Part of the Security+ SY0-701 daily rotation — threats → architecture → implementation → operations → governance, with a Wazuh home-lab step every 4th day.*
