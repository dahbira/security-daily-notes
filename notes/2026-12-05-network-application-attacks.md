# Day 3 — Network & Application Attacks: DoS/DDoS, On-Path (MITM), Injection

**Track:** CompTIA Security+ SY0-701 — Domain 1/2: Threats, Attacks & Vulnerabilities
**Date:** 2026-12-05
**Format:** Blue-team study note — what it is, why a SOC analyst cares, detection angle, mini quiz

---

## 1. What It Is

### Denial of Service (DoS) and Distributed DoS (DDoS)
A DoS attack aims to make a system or service unavailable to legitimate users. A **single-source DoS** comes from one host; a **DDoS** uses many compromised machines (a botnet) at once. Common flavors:

- **Volumetric** — saturate bandwidth (e.g., UDP floods, DNS/NTP/memcached *amplification*, where small spoofed requests trigger large responses toward the victim).
- **Protocol** — exhaust connection state on servers/firewalls (e.g., **SYN flood**: thousands of TCP SYNs, never completing the three-way handshake).
- **Application-layer** — expensive requests that look legitimate (e.g., HTTP GET/POST floods, slowloris holding connections open).

### On-Path Attack (formerly "Man-in-the-Middle")
The attacker positions themselves **between two parties** to intercept, read, or alter traffic. Techniques:

- **ARP spoofing/poisoning** on a LAN — attacker sends forged ARP replies so victims send traffic through the attacker's machine.
- **Rogue Wi-Fi / evil twin** — a fake access point with a legitimate-looking SSID.
- **SSL/TLS stripping** — downgrading HTTPS to HTTP so credentials travel in plaintext.
- **DNS spoofing** — poisoning DNS answers to redirect users to malicious IPs.

### Injection Attacks (application layer)
The attacker supplies crafted input that the application interprets as commands:

- **SQL injection (SQLi)** — input like `' OR 1=1 --` alters a database query to dump data or bypass login.
- **Command injection** — unsanitized input reaches an OS shell (e.g., `; cat /etc/passwd`).
- **Cross-site scripting (XSS)** — malicious script injected into pages other users view (stored vs. reflected).

---

## 2. Why a SOC Analyst Cares

- **DDoS is loud but dangerous as cover.** Tier 1 analysts must spot when a flood is masking a quieter intrusion elsewhere (credential stuffing, data exfiltration). You triage: is this *just* availability impact, or a diversion?
- **On-path attacks often surface as small anomalies first** — certificate warnings users report, duplicate MAC/IP mappings, unexpected ARP churn. These are classic "low-and-slow" Tier 1 escalations.
- **Injection attempts live in web server and WAF logs** — arguably the most common alert category a new analyst touches. Knowing what `' OR 1=1` or `<script>` in a URI looks like separates a 2-minute triage from a missed breach.
- All three map directly to **MITRE ATT&CK** (e.g., T1498 Network DoS, T1557 Adversary-in-the-Middle, T1190 Exploit Public-Facing Application) — expect interview questions on this mapping.

---

## 3. Detection Angle

| Attack | Where you see it | What to look for |
|---|---|---|
| Volumetric DDoS | NetFlow, firewall, CDN/DDoS provider dashboards | Sudden traffic spike from many sources; asymmetric request/response ratios (amplification) |
| SYN flood | Firewall / netstat / IDS | Huge count of `SYN_RECV` half-open connections; high SYN-to-ACK ratio |
| App-layer HTTP flood | Web server access logs, WAF | Same URL hammered by rotating IPs; abnormal requests/second per session |
| ARP spoofing | Switch logs, endpoint ARP tables, IDS (e.g., arpwatch, Zeek) | Multiple IPs claiming one MAC, or a MAC flapping between switch ports |
| TLS stripping / evil twin | User reports, proxy logs, wireless IDS | Cert errors, HTTP where HTTPS is expected, duplicate SSIDs with different BSSIDs |
| SQLi / XSS | Web access logs, WAF alerts | `'`, `UNION SELECT`, `--`, `<script>`, `alert(` encoded or raw in query strings |

**Quick hands-on check (safe, your own lab):** in the home lab, `netstat -an | findstr SYN` on Windows (or `ss -ant state syn-recv` on Linux) shows half-open connections — execute this on your own VMs and record your baseline output so a flood is recognizable later.

---

## 4. Mini Quiz

**Q1.** An attacker sends small DNS queries with a spoofed source IP (the victim's), causing servers to send large responses to the victim. What is this called?
<details><summary>Answer</summary><b>DNS amplification</b> — a type of reflected volumetric DDoS attack.</details>

**Q2.** Users on one LAN segment suddenly report certificate warnings, and a switch shows one MAC address claiming several IP addresses. What attack should you suspect, and at what layer does it operate?
<details><summary>Answer</summary><b>ARP spoofing/poisoning</b> enabling an on-path (MITM) attack — it operates at Layer 2 (data link).</details>

**Q3.** A WAF alert shows a login form submission containing `' OR '1'='1`. What attack is this, and what is the primary defense?
<details><summary>Answer</summary><b>SQL injection</b>. Primary defense: <b>parameterized queries / prepared statements</b> (plus input validation and least-privilege DB accounts).</details>

---

*Next: Day 4 switches to the Wazuh home SOC lab — Step 1: installing the Wazuh manager on LNX-SRV01 (192.168.1.150).*
