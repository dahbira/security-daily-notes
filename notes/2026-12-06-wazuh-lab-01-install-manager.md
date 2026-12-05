# Wazuh Home SOC Lab — Step 1: Install the Wazuh Manager (All-in-One)

**Date:** 2026-12-06 · **Lab day:** 4 of rotation · **Target:** LNX-SRV01 (192.168.1.150)
**Environment:** VirtualBox lab, 192.168.1.0/24 — WIN-WS01 (192.168.1.114), LNX-SRV01 (192.168.1.150)

> **Lab rule:** Nothing in this file claims a result you have not produced. Everywhere you see `>>> RECORD YOUR OUTPUT HERE`, run the command on LNX-SRV01 and paste what you actually saw. Your pasted output is your evidence — that habit *is* the SOC job.

---

## 1. What we are building and why

A home SOC needs three things: **log collection**, **storage/search**, and a **console**. Wazuh gives all three for free:

| Component | Role in your SOC | Default port |
|---|---|---|
| Wazuh manager | Receives agent events, runs detection rules, API | 1514 (events), 1515 (enrollment), 55000 (API) |
| Wazuh indexer | OpenSearch-based store/search for alerts | 9200 (local) |
| Wazuh dashboard | Web UI you will triage alerts in | 443 |

For a two-VM home lab we install all three on LNX-SRV01 (an **all-in-one / single-node** deployment). In a real company these would be separate servers or a cluster — same components, same ports, just scaled out.

**Why a SOC analyst cares:** this is the same architecture as the SIEM/XDR stack you will be paid to watch (Splunk, Sentinel, QRadar — different names, same idea). Building it yourself means that when an interviewer asks "how does a SIEM actually work?" you answer from muscle memory, not a flashcard.

## 2. Prerequisites checklist (verify before you touch anything)

On **LNX-SRV01** (Ubuntu Server 22.04 or 24.04 recommended):

```bash
# CPU and RAM — minimum 2 vCPU / 4 GB RAM for all-in-one; the indexer is the hungry one
nproc
free -h

# Disk — aim for 50 GB+ free
df -h /

# Network — must have the static IP and outbound internet
ip a | grep 192.168.1.150
ping -c 3 packages.wazuh.com
```

```
>>> RECORD YOUR OUTPUT HERE (nproc / free -h / df -h / ping)
```

**Pass criteria:** ≥2 CPUs, ≥4 GB RAM, ≥50 GB free, replies from `packages.wazuh.com`. If RAM is under 4 GB, shut the VM down and raise it in VirtualBox settings first — the indexer will fail to start otherwise, and that is the #1 cause of broken installs.

## 3. Update the OS

```bash
sudo apt update && sudo apt upgrade -y
```

```
>>> RECORD YOUR OUTPUT HERE (last ~5 lines is fine)
```

## 4. Run the Wazuh installation assistant

The official quickstart ships a versioned install script. **Check the current version first** at <https://documentation.wazuh.com/current/quickstart.html> and substitute it below (`4.12` is used as the example):

```bash
cd ~
curl -sO https://packages.wazuh.com/4.12/wazuh-install.sh
sudo bash ./wazuh-install.sh -a
```

`-a` = all-in-one: installs and configures manager + indexer + dashboard on this one VM. Expect it to take 5–15 minutes depending on your internet.

**Expected output pattern** (do not copy mine — record yours):

```
INFO: --- Summary ---
INFO: You can access the web interface https://<wazuh-dashboard-ip>
    User: admin
    Password: <generated-password>
INFO: Installation finished.
```

⚠️ **When the install finishes it prints the generated `admin` password exactly once in the summary.** Copy it immediately into your password manager. It is also stored inside `wazuh-install-files.tar` (in `wazuh-passwords.txt`) — treat that tarball like a credential and do not commit it anywhere.

```
>>> RECORD YOUR OUTPUT HERE (the "Installation finished" block; redact the password itself)
```

## 5. Verification checks — prove the stack is alive

Run **all four** checks. A step that "probably worked" is not done.

**Check 1 — services:**
```bash
sudo systemctl status wazuh-manager wazuh-indexer wazuh-dashboard --no-pager
```
All three should read `active (running)`.

**Check 2 — manager internals:**
```bash
sudo /var/ossec/bin/wazuh-control status
```
Expected: `wazuh-modulesd is running...`, `wazuh-analysisd is running...` etc.

**Check 3 — listening ports:**
```bash
sudo ss -tlnp | grep -E ':(443|1514|1515|55000|9200)\b'
```
Expected: dashboard on 443, agent comms on 1514/1515, API on 55000, indexer on 9200 (localhost).

**Check 4 — API answers:**
```bash
curl -k -u admin:'YOUR_PASSWORD' https://192.168.1.150:55000/
```
Expected: a JSON blob with `"title": "Wazuh API REST"` and version info.

```
>>> RECORD YOUR OUTPUT HERE (all four checks)
```

## 6. Open the firewall (if ufw is active)

```bash
sudo ufw allow 443/tcp    # dashboard
sudo ufw allow 1514/tcp   # agent event traffic
sudo ufw allow 1515/tcp   # agent enrollment
sudo ufw allow 55000/tcp  # API (lab only — restrict to 192.168.1.0/24 if you like)
sudo ufw status verbose
```

```
>>> RECORD YOUR OUTPUT HERE
```

## 7. First login — from WIN-WS01

1. On **WIN-WS01** (192.168.1.114), open a browser to `https://192.168.1.150`.
2. Accept the self-signed certificate warning (expected — it's your own lab CA).
3. Log in as `admin` with the password from step 4.
4. You should land on the Wazuh dashboard overview. Right now there are **zero agents** — that emptiness is exactly what lab step 2 fixes.

```
>>> RECORD HERE: screenshot filename + one sentence describing what the dashboard shows on first login
```

## 8. Troubleshooting (most common failures)

| Symptom | Likely cause | Fix |
|---|---|---|
| `wazuh-indexer` won't start | RAM < 4 GB | Add memory, `sudo systemctl restart wazuh-indexer` |
| Dashboard 503 / blank | Indexer still bootstrapping | Wait 2–3 min; check `sudo systemctl status wazuh-indexer` |
| Can't reach :443 from WIN-WS01 | Firewall or wrong VM network mode | Confirm both VMs are on the same VirtualBox network (bridged or same host-only adapter); recheck ufw |
| Login rejected | Wrong password | Extract `wazuh-passwords.txt` from `~/wazuh-install-files.tar` |
| Manager errors | — | `sudo tail -50 /var/ossec/logs/ossec.log` |

Nuclear option if the install is truly broken: `sudo bash ./wazuh-install.sh -u` uninstalls everything cleanly, then rerun step 4.

## 9. Wrap-up

- [ ] Install completed, credentials stored safely
- [ ] All 4 verification checks passed and output recorded
- [ ] Firewall opened, dashboard reachable from WIN-WS01
- [ ] Outputs pasted into the record blocks above

**Today's result:** a live Wazuh server with nothing monitoring it yet — a SOC with an empty queue.
**Next lab day (day 8):** Step 2 — install the Wazuh agent on WIN-WS01 and enroll it against 192.168.1.150 so your first endpoint starts shipping events.

---

*Part of the Security+ SY0-701 daily rotation — threats → architecture → implementation → operations → governance, with a Wazuh home-lab step every 4th day.*
