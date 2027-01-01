# Wazuh Home SOC Lab — Step 6: Custom Alerting Rules (Detect Your Own Attack Chain)

**Date:** 2027-01-02 · **Lab day:** 24 of rotation · **Manager/SIEM:** LNX-SRV01 (192.168.1.150) · **Attack host:** WIN-WS01 (192.168.1.114)
**Environment:** VirtualBox lab, 192.168.1.0/24

> **Lab rule:** Nothing in this file claims a result you have not produced. Everywhere you see `>>> RECORD YOUR OUTPUT HERE`, run the step yourself and paste what you actually saw. Today you *will* execute a small, safe re-run of two attack behaviours — but only the exact commands in this guide, on your own lab VMs.

> **Safety / rules of engagement:** The simulated behaviours (failed logons with a fake account, an encoded `whoami`) run on WIN-WS01 only, use no real credentials, no malware, and touch nothing outside 192.168.1.0/24. Do not point these commands at any machine you do not own.

**Prerequisites:** Steps 1–5 complete. Wazuh manager + dashboard reachable at `https://192.168.1.150`, agent `WIN-WS01` Active, Sysmon logging Event IDs 1 and 3, and your day-16 timeline/write-up done (Step 5) so you know exactly which behaviours you need to detect.

---

## 1. What we are doing and why

Until now, your detections came from Wazuh's **default ruleset** — thousands of vendor-shipped rules. Today you cross the line from *consumer* to *author*: you write **custom local rules** that detect the exact attack chain from your day-16 simulation, tuned by you, with your severity levels and MITRE mappings.

**Why a SOC analyst cares:** every real SIEM deployment needs tuning and custom detections — the defaults are noisy in some places and blind in others. A Tier 1 who can say "I wrote a frequency rule that catches password spraying in 2 minutes, and I tested it" is no longer just an alert-clicker. Detection engineering (even at this small scale) is one of the fastest ways to stand out for Tier 2.

**Concept recap (Security+ operations domain):** a detection rule = *match conditions* (what to look for) + *aggregation* (how often, in what window) + *severity* (how loud to scream). Get any of the three wrong and you get either missed incidents (false negatives) or alert fatigue (false positives).

## 2. Pre-flight check

On LNX-SRV01:

```bash
sudo /var/ossec/bin/agent_control -l
ls -l /var/ossec/etc/rules/local_rules.xml
sudo systemctl status wazuh-manager --no-pager | head -5
```

**Pass criteria:** `WIN-WS01` listed as Active, `local_rules.xml` exists (it ships with the manager), manager service active.

```
>>> RECORD YOUR OUTPUT HERE (agent status + current size/date of local_rules.xml)
```

## 3. Understand the two behaviours you must detect

From your Step 5 timeline, the day-16 attack produced two behaviours the defaults handled *weakly or generically*:

| Behaviour | Telemetry | Default handling | Your custom detection goal |
|---|---|---|---|
| Password brute force | Windows Security **4625** burst | Individual low-level alerts, easy to miss in noise | **One high-severity alert** when ≥8 failures hit in 120 seconds |
| Encoded PowerShell | Sysmon **Event 1** with `-enc`/`-EncodedCommand` in the command line | May match a generic suspicious-command rule, or nothing at all | **A dedicated rule** matching powershell.exe + encoded-command flags, mapped to T1059.001 + T1027 |

Two facts that make today's rules work:

1. **Wazuh groups:** Windows logon-failure events are decoded into the rule group `win_authentication_failed`. Sysmon Event 1 events are decoded into the group `sysmon_event1`. Your custom rules will hang off these groups instead of re-parsing raw logs. (Group names are stable in Wazuh 4.x; if a rule stays silent in testing, section 9 shows how to find the real group/rule IDs from your own dashboard.)
2. **Local rule IDs:** IDs **100000–119999** are reserved for local custom rules. Never reuse an ID, and never edit files outside `local_rules.xml` — upgrades overwrite the stock ruleset but never your local file.

## 4. Back up, then write the rules

On LNX-SRV01:

```bash
sudo cp /var/ossec/etc/rules/local_rules.xml /var/ossec/etc/rules/local_rules.xml.bak-$(date +%F)
sudo nano /var/ossec/etc/rules/local_rules.xml
```

Append these two groups **inside** the existing `<group>...</group>` structure — i.e., paste them as new `<group>` blocks between the existing groups, not nested inside another group:

```xml
<!-- ===== LAB: custom detections for day-16 attack chain ===== -->

<!-- Behaviour 1: Windows logon brute force / password spraying -->
<group name="local,windows,authentication,">
  <rule id="100100" level="10" frequency="8" timeframe="120">
    <if_matched_group>win_authentication_failed</if_matched_group>
    <description>Possible brute force: 8 or more failed Windows logons within 2 minutes</description>
    <mitre>
      <id>T1110</id>
    </mitre>
  </rule>
</group>

<!-- Behaviour 2: encoded / obfuscated PowerShell execution (Sysmon Event 1) -->
<group name="local,sysmon,powershell,">
  <rule id="100101" level="12">
    <if_group>sysmon_event1</if_group>
    <field name="win.eventdata.image" type="pcre2">(?i)\\powershell\.exe$</field>
    <field name="win.eventdata.commandLine" type="pcre2">(?i)(-enc\b|-ec\b|-encodedcommand|frombase64string)</field>
    <description>Encoded PowerShell command line detected on $(win.system.computer)</description>
    <mitre>
      <id>T1059.001</id>
      <id>T1027</id>
    </mitre>
  </rule>
</group>
```

Read the rules as an analyst:

- `frequency="8" timeframe="120"` — the rule only fires on the **8th matching event within a 120-second sliding window**. This is the anti-noise control: a user mistyping a password twice never alerts.
- `if_matched_group` / `if_group` — inherit all the decoding Wazuh already did. You are *specializing* an existing detection family, not rebuilding it.
- `type="pcre2"` — case-insensitive regex on decoded JSON fields, so `-ENC`, `-EncodedCommand`, `-ec` and `FromBase64String` all trip rule 100101.
- `$(win.system.computer)` — variable substitution: the alert text itself names the host. Small touch, big readability win in a queue.
- `<mitre>` — the dashboard will show ATT&CK technique badges on your alerts. This is what makes your screenshots interview-ready.

## 5. Validate the configuration

Typos in XML break the manager at restart, so validate **before** restarting:

```bash
sudo /var/ossec/bin/wazuh-analysisd -t
```

**Pass criteria:** ends with `Total errors: 0`. If it reports an error, read the line number, fix the XML, and re-run. (If `wazuh-analysisd -t` is unavailable in your version, skip ahead — the restart in step 6 performs the same validation, and errors will appear in `ossec.log`.)

```
>>> RECORD YOUR OUTPUT HERE (validation result)
```

## 6. Reload and confirm the rules are live

```bash
sudo systemctl restart wazuh-manager
sleep 5
sudo grep -i "error" /var/ossec/logs/ossec.log | tail -5
sudo grep "100100\|100101" /var/ossec/logs/ossec.log | tail -5 || echo "rule IDs not in log (normal) - verifying via live test instead"
```

**Pass criteria:** manager comes back `active (running)` and no XML/rule errors in the log tail.

```
>>> RECORD YOUR OUTPUT HERE (service status + any log lines)
```

## 7. Live-fire test (the only honest way to verify a detection)

### 7a. Trip rule 100100 — brute force burst

On **WIN-WS01**, open an elevated Command Prompt and run 10 failed logons against the machine itself with a **non-existent** account:

```cmd
for /l %i in (1,1,10) do @(net use \\WIN-WS01\IPC$ /user:nosuchuser WrongPass123! 2>nul & echo attempt %i)
```

Expected: 10 "system error 1326 / access denied" style failures, each generating a Windows **4625** on WIN-WS01, which the agent ships to the manager. Within ~a minute of attempt #8, rule **100100** should fire once.

### 7b. Trip rule 100101 — encoded PowerShell

Still on WIN-WS01, in a normal PowerShell window, generate a Base64 blob of the harmless string `whoami` and execute it via the encoded-command flag:

```powershell
$b = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('whoami'))
powershell -enc $b
```

Expected: `whoami` output (your hostname\user) — and a Sysmon Event 1 whose command line contains `-enc`, which should trip rule **100101**.

```
>>> RECORD YOUR OUTPUT HERE (what each command printed on WIN-WS01)
```

## 8. Verify the alerts (dashboard + CLI cross-check)

### 8a. Dashboard

In **Threat Hunting → Events**, filter:

```
agent.name: "WIN-WS01" AND rule.id: 100100
```

then

```
agent.name: "WIN-WS01" AND rule.id: 100101
```

**Pass criteria:** one alert each, level 10 and 12 respectively, with your custom descriptions and the MITRE badges visible. Open the 100101 alert and confirm the full encoded command line is in the event data — that's your screenshot for the portfolio (`06-custom-rule-100101.png`).

### 8b. Manager CLI

```bash
sudo jq -c 'select(.agent.name=="WIN-WS01") | select(.rule.id=="100100" or .rule.id=="100101") | {ts: .timestamp, rule: .rule.id, level: .rule.level, desc: .rule.description}' \
  /var/ossec/logs/alerts/alerts.json | tail -10
```

```
>>> RECORD YOUR OUTPUT HERE (alert JSON lines + dashboard screenshot names)
```

### 8c. Stretch goal — chained severity

Add a third rule that escalates when encoded PowerShell repeats (e.g., an attacker retrying):

```xml
<group name="local,sysmon,powershell,">
  <rule id="100102" level="14" frequency="3" timeframe="300">
    <if_sid>100101</if_sid>
    <description>Repeated encoded PowerShell on $(win.system.computer) - 3 executions in 5 minutes</description>
    <mitre>
      <id>T1059.001</id>
    </mitre>
  </rule>
</group>
```

`if_sid` makes 100102 a **child** of 100101 — this is how real detections stack: generic → specific → campaign-level. Validate, restart, run 7b three more times, and record whether 100102 fires.

```
>>> RECORD YOUR OUTPUT HERE (did 100102 fire? paste the alert)
```

## 9. Verification check (done means done)

- [ ] `local_rules.xml` backed up before editing; backup file named with today's date
- [ ] `wazuh-analysisd -t` (or restart + log check) passed with no XML errors
- [ ] Rule **100100** fired exactly once during the 10-attempt burst — not 10 times (frequency worked)
- [ ] Rule **100101** fired on the encoded `whoami`, level 12, MITRE T1059.001 + T1027 shown
- [ ] Alert evidence cross-checked in BOTH dashboard and `alerts.json`
- [ ] Screenshot of the 100101 alert detail saved for the portfolio
- [ ] All `>>>` placeholders in your copy of this log replaced with real output

## 10. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Manager fails to restart | XML syntax error in local_rules.xml | Check `sudo tail -30 /var/ossec/logs/ossec.log`, fix the reported line, or restore the backup and re-apply edits |
| 100100 never fires | Group name mismatch, or the 4625s never reached the manager | In the dashboard, open any 4625 from WIN-WS01, expand the JSON, and read the `rule.groups` array — use the exact failed-logon group your version shows in `if_matched_group` |
| 100100 fires on attempt #1–2 | `frequency`/`timeframe` attributes placed on the wrong element or misspelled | They belong on the `<rule>` element itself; re-check against section 4 |
| 100101 never fires | Sysmon not logging Event 1 for powershell, or field names differ | Confirm on WIN-WS01: `Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational -MaxEvents 20` shows Event 1 for powershell.exe; in the dashboard, open the Sysmon event JSON and copy the exact `win.eventdata.*` field paths |
| 100101 fires but description shows raw `$(...)` | Variable name not valid for that event | Check the event JSON for the correct field (e.g. `win.system.computer` vs `agent.name`) and adjust |
| Alerts fire but wrong level | A higher-priority default rule matched first | Rules evaluate most-specific-first within a group; check which rule IDs appear on the alerts and adjust your `if_group`/level |
| Nothing reaches the manager at all | Agent offline after restart, or firewall | `sudo /var/ossec/bin/agent_control -l` on LNX-SRV01; on WIN-WS01 check the Wazuh agent service and `netstat -an | findstr 1514` |

## 11. Wrap-up

**Today's result:** your SIEM now detects your own attack chain with rules *you* authored, tuned, and live-tested — the core loop of detection engineering: hypothesize → write → validate → attack → verify.
**Next lab day (day 28):** Step 7 — **phishing triage playbook**: turn everything so far into a repeatable Tier 1 playbook — header analysis, URL/attachment detonation criteria, verdict categories, escalation thresholds — written against the alerts and data sources your lab can actually produce.

---

*Part of the Security+ SY0-701 daily rotation — threats → architecture → implementation → operations → governance, with a Wazuh home-lab step every 4th day.*
