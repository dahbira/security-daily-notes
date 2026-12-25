# Day 19 — Secure Protocols & Network Implementation

**Date:** 2026-12-26 · **Track:** Security+ SY0-701 rotation · **Domain:** 3 — Implementation · **Type:** Study note
**Previous:** [Day 18 — Authorization models & account hardening](2026-12-25-authorization-models-account-hardening.md)

---

## 1. What this is

The internet was built on protocols designed in an era of implicit trust. Telnet, FTP, HTTP, DNS, SNMPv1/v2c, and NTP all move data in cleartext and authenticate weakly or not at all. **Secure protocols** are the replacement layer: they wrap or redesign legacy protocols to provide three properties:

1. **Confidentiality** — encryption stops anyone on the path from reading the traffic.
2. **Integrity** — message authentication detects tampering in transit.
3. **Authentication** — servers (and sometimes clients) prove identity with certificates, keys, or signed records.

"Implementing secure protocols" means two things operationally: **turning the secure variant on** (TLS instead of HTTP, SSH instead of Telnet, SNMPv3 instead of v2c) and **turning the weak variant off** (no TLS 1.0/1.1 fallback, no SNMP "public" community, no LDAP simple bind). The second half is the one everyone forgets — and the one attackers count on.

## 2. The protocol map

| Protocol | Port(s) | Replaces | What it gives you | Watch for |
|---|---|---|---|---|
| HTTPS / TLS 1.2–1.3 | TCP 443 | HTTP (80) | Encryption + server authentication via certificates; TLS 1.3 mandates forward secrecy (ECDHE) | Downgrade to TLS 1.0/1.1, self-signed certs, SNI/destination mismatch |
| SSH | TCP 22 | Telnet (23), rlogin/rsh | Encrypted remote shell + file transfer (SFTP), key-based auth | Password auth enabled, port forwarding/tunneling, SSH on odd ports |
| IPsec (VPN) | UDP 500 (IKE), IP proto 50 (ESP) / 51 (AH) | Cleartext WAN links | Packet-level encryption + integrity; ESP encrypts, AH only authenticates | IKE aggressive mode, weak pre-shared keys, tunnel flaps |
| S/MIME | Email layer (over SMTP 587/465) | Cleartext email | Signed + encrypted mail via user certificates | Unsigned "IT department" mails, certificate mismatches |
| DNSSEC | UDP/TCP 53 | Unsigned DNS | Signed records (RRSIG/DNSKEY/DS) — integrity + authenticity, **not** confidentiality | Validation failures, spoofed unsigned zones |
| DoT / DoH | TCP 853 / TCP 443 | Cleartext DNS to resolvers | Encrypted DNS transport | DoH bypassing internal DNS logging and blocking |
| WPA3-Personal (SAE) | 802.11 wireless | WPA2-PSK | Offline-dictionary-resistant handshake + forward secrecy + protected management frames | Transition-mode downgrade to WPA2, evil twins |
| WPA3-Enterprise / 802.1X / EAP | UDP 1812–1813 (RADIUS) | Shared Wi-Fi passwords | Per-user auth via RADIUS; EAP-TLS uses client certificates (strongest) | PEAP-MSCHAPv2 credential relay, rogue RADIUS, deauth floods |
| SNMPv3 | UDP 161/162 | SNMPv1/v2c | User-based auth + optional encryption (authPriv) | v2c community "public"/"private" still answering |
| NTPsec / NTS | UDP 123 (+ TCP 4460 for NTS-KE) | Unauthenticated NTP | Authenticated time via TLS (NTS, RFC 8915) | NTP amplification (monlist), time tampering vs logs |

Also worth knowing for the exam and the job: **LDAPS** (TCP 636) replaces LDAP simple bind (389, cleartext credentials); **SFTP** rides inside SSH (port 22) while **FTPS** wraps FTP in TLS (990 implicit / 21 explicit) — two different answers to the same problem.

## 3. Why a SOC analyst cares

1. **Encryption cuts both ways.** Every protocol you secure blinds an attacker — and also blinds you. Once everything runs over TLS/SSH/DoH, your visibility shifts from *content* to *metadata*: who talked to whom, when, for how long, with what client fingerprint. Modern SOC work is largely metadata analysis for exactly this reason.
2. **Attackers live inside encrypted channels.** C2 over HTTPS and DoH, exfiltration over SFTP, persistence over SSH tunnels. "It's encrypted" does not mean "it's safe" — it means you detect with fingerprints, certificates, and behavior instead of payloads.
3. **Cleartext sightings are high-fidelity signals.** Telnet, FTP, HTTP to an internal portal, SNMPv2c "public", LDAP simple bind — in a hardened environment these are either misconfigurations you ticket, or an attacker falling back to whatever works. Either way, you win by alerting on them.
4. **Downgrade is an attack, not a curiosity.** TLS 1.0 negotiated where 1.3 is policy, WPA3 transition mode abused, NTLMv1 where Kerberos should be — downgrade attempts map directly to the on-path/MITM techniques from Day 5 and Day 11.
5. **Time is evidence.** NTP keeps your log timestamps trustworthy. If an attacker skews a clock, your detection timeline (lab step 5, coming next) falls apart. Authenticated time (NTS) and monitored drift are quietly security-critical.

## 4. Detection angles (the blue-team part)

### 4.1 TLS — read the handshake, not the payload
- **JA3/JA3S fingerprinting** (Zeek `ssl.log`): a hash of the client hello / server hello. Known malware families have stable JA3 hashes; threat-intel feeds publish them.
- **Certificate anomalies:** self-signed certs on internet-facing services, brand-new certs (< 7 days old) on long-lived infrastructure, issuer/subject mismatches, certs for lookalike domains.
- **Version/cipher downgrade:** alert on TLS 1.0/1.1 or export-grade ciphers negotiated anywhere in your estate (deprecated by RFC 8996). Modern legitimate clients never ask for these.
- **Metadata beaconing:** periodic same-size connections to one rare destination, low jitter, long-lived sessions. Content is hidden; rhythm is not.
- Splunk-flavored example:
  ```spl
  index=zeek sourcetype=zeek:ssl tls_version IN ("TLSv10","TLSv11","SSLv3")
  | stats count by src_ip, dest_ip, server_name, tls_version
  ```

### 4.2 DNS — defend port 53, hunt DoH
- Force endpoints to internal resolvers: block egress UDP/TCP 53 except from resolvers, and alert on anything that tries anyway.
- Alert on connections to **known public DoH endpoints** (1.1.1.1, 8.8.8.8, dns.google, cloudflare-dns.com) from servers — servers almost never need DoH.
- Log DNSSEC validation failures at the resolver; a spike can indicate an attempted spoof in progress.

### 4.3 SSH — authentication and tunnels
- Failed password events: Windows **Event 4625**, Linux `/var/log/auth.log` ("Failed password") — you simulated exactly this in lab step 4.
- Alert where `sshd` accepts **password** auth but policy is keys-only.
- Tunnel indicators: long-lived sessions with asymmetric byte counts, SSH on non-22 ports, unexpected outbound SSH from servers (reverse tunnels, `ssh -R`).
- Sysmon Event ID 3 catches `ssh.exe` spawned by Office or script interpreters — a classic living-off-the-land move (Day 16).

### 4.4 Cleartext protocol sweeps (easy, high value)
Run a weekly hunt for destination ports **21 (FTP), 23 (Telnet), 69 (TFTP), 161 (SNMP), 389 (LDAP), and 80 to internal assets**. Every hit gets explained or ticketed. This one hunt finds more real misconfiguration than most appliances do.

### 4.5 Wireless — downgrade and evil twins
- Watch for clients on WPA3 SSIDs suddenly authenticating via WPA2 (transition-mode downgrade).
- Deauthentication floods plus a lookalike SSID = evil twin / KARMA-style attack; many wireless IPS platforms alert on this natively.
- 802.1X: spikes in EAP failures or RADIUS rejects for valid users — possible credential stuffing against PEAP-MSCHAPv2.

### 4.6 SNMP & NTP — the quiet protocols
- SNMP: any v1/v2c query with community `public`/`private` from outside the NMS subnet; config-change traps from devices outside change windows.
- NTP: alert on time drift beyond your tolerance (500 ms is a common SOC threshold) and on `monlist` queries (amplification attacks, CVE-2013-5211). Correlate clock jumps with gaps in log ingestion.

## 5. Lab tie-in (optional, ~20 min)

You already have Sysmon wired into Wazuh from lab step 3. Run this hunt on the manager (LNX-SRV01, 192.168.1.150):

1. In the Wazuh dashboard, open **Threat Hunting → Events** and filter for Sysmon **Event ID 3** (network connection) from WIN-WS01 (192.168.1.114).
2. Add a filter for `destination.port` in `21, 23, 69, 161, 389`.
3. On WIN-WS01, generate a deliberate hit: run `telnet 192.168.1.150 23` (or `ftp 192.168.1.150`). It will fail — Sysmon still logs the connection attempt, which is the point.
4. **Execute and record your output here:** does the attempt appear in the dashboard? Which process made it? Note the exact JSON field path you filtered on — that path becomes the condition for your first custom rule in the upcoming "alerting rules" lab step.

## 6. Mini quiz

**Q1.** A workstation stops querying your internal resolver at 10.10.1.5:53 and starts making HTTPS connections to `1.1.1.1` and `dns.google`. What changed, why do you care, and name one detection you could deploy.

<details><summary>Answer</summary>
The host (or malware on it) switched to DNS-over-HTTPS, bypassing internal DNS logging and sinkholing. The SOC loses its richest low-cost telemetry. Detections: alert on egress to known DoH resolver IPs/domains (especially from servers), enforce a block-and-log firewall rule for TCP 853 and known DoH endpoints, or flag TLS connections whose SNI/certificate matches public DoH providers.
</details>

**Q2.** Your vulnerability scanner reports a network printer answering SNMPv2c with community string `public`. What is the risk, and what is the fix?

<details><summary>Answer</summary>
Cleartext, guessable community strings leak device configuration (and sometimes credentials) to anyone on the network; a write-enabled community lets an attacker reconfigure the device. Fix: disable v1/v2c or change the string immediately, move to SNMPv3 with authPriv, restrict queries to the NMS subnet with ACLs, and monitor for queries from non-NMS hosts.
</details>

**Q3.** Why does TLS 1.3's mandatory forward secrecy change how a SOC must approach traffic inspection?

<details><summary>Answer</summary>
TLS 1.3 requires ephemeral key exchange (ECDHE), so recorded ciphertext can never be decrypted later — even if the server's private key is stolen afterwards. Retrospective decryption of captured traffic is off the table; inspection must happen inline (a controlled TLS proxy at the egress point) or not at all. That is exactly why metadata-based detection — JA3 fingerprints, certificate anomalies, timing and volume analysis — carries so much weight in a modern SOC.
</details>

---

## Key takeaways

- Secure = encrypted **and** authenticated **and** the weak variant disabled. The third clause is where real environments fail.
- Once traffic is encrypted, your sensors move to metadata: fingerprints, certificates, timing, and volume.
- Cleartext protocol sightings and downgrade attempts are cheap, high-fidelity detections — build them this week.
- Protect your clock: NTP integrity underpins every incident timeline you will ever write.

**Next:** Day 20 is a lab day — lab step 5, the detection timeline write-up for the simulated attack you ran on WIN-WS01.
