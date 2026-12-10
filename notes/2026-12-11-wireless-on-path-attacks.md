# Wireless & On-Path (MITM) Attacks — SOC Study Note

**Date:** 2026-12-11
**Track:** Security+ SY0-701 — Domain 1 (Threats, Attacks & Vulnerabilities)
**Author:** Toheeb Adigun Gbolahan

## What It Is

### Wireless attacks

- **Rogue access point** — an unauthorized AP connected to the wired network (by an employee or an attacker). It bypasses the organization's wireless policy and can offer attackers a quiet backdoor onto the LAN.
- **Evil twin** — a malicious AP that copies a legitimate SSID (often with a stronger signal) so clients associate with it. Frequently paired with a captive portal to harvest credentials, or used as the entry point for an on-path attack.
- **Deauthentication / disassociation attacks** — forged management frames that force clients off an AP. Used as a wireless denial of service, or to push a client onto an evil twin, or to force a reconnection so the attacker can capture the WPA2 4-way handshake for offline password cracking.
- **Jamming** — RF interference that degrades or kills wireless service. Hard to hide, easy to notice.
- **Legacy items to know for the exam:** WPS PIN brute-force and WEP IV attacks. Rare in a modern enterprise, but still tested.

### On-path attacks (formerly "man-in-the-middle")

An on-path attacker interposes themselves between two parties and can read, modify, or relay traffic without either side knowing. Common variants:

- **ARP spoofing / poisoning** — on a switched IPv4 LAN, the attacker sends forged gratuitous ARP replies so victims map the default gateway's IP to the attacker's MAC. Traffic flows through the attacker. This is the classic LAN on-path technique.
- **DNS spoofing** — once on-path, forge DNS answers to redirect victims to attacker-controlled sites.
- **SSL stripping / downgrade** — intercept the first HTTP connection and keep the victim on plain HTTP while the attacker maintains HTTPS to the real server. HSTS exists largely to kill this.
- **Relay attacks** — capture an authentication attempt (e.g., NTLM) and replay it elsewhere to impersonate the victim.

## Why a SOC Analyst Cares

- Wireless expands the attack surface past the wired perimeter; an attacker in the parking lot or a neighboring office can attempt it without physical access.
- Evil twin + captive portal is a credential-harvesting staple — those credentials feed directly into the password-attack playbook (see note 2026-12-09).
- On-path access turns passive eavesdropping into session hijacking and credential theft on networks that lack port-level controls.
- Remote staff on home or café Wi-Fi are exposed to networks you don't control; VPN and certificate validation are your compensating controls.
- Wireless events rarely reach the SIEM by default — knowing where this telemetry lives is a differentiator for a Tier 1 analyst.

## Detection Angle

- **Rogue AP / evil twin:** maintain an authorized inventory of BSSIDs and hardware; wireless intrusion prevention (WIPS) alerts when an unauthorized AP broadcasts a protected SSID or connects to the wired LAN. Treat "same SSID, wrong BSSID/channel/vendor OUI" as a lead.
- **Deauth floods:** a spike in deauthentication/disassociation frames, or clients repeatedly dropping and rejoining, suggests an attack rather than a coverage problem.
- **ARP poisoning:** look for duplicate IP↔MAC mappings, gratuitous ARP bursts, and the gateway MAC suddenly changing on hosts. Host tools (arpwatch) and network tools (Zeek) catch this; switches with **Dynamic ARP Inspection (DAI)** block it and log violations.
- **TLS anomalies:** unexpected certificate changes mid-relationship or a session that silently stays on HTTP where HTTPS is expected are downgrade red flags.
- **Host telemetry:** Windows wireless/network profile events and Linux wpa_supplicant logs can be collected by a Wazuh agent — a candidate data source for the home SOC build.
- **Defenses that enable detection:** WPA3 or WPA2-Enterprise with 802.1X/EAP-TLS (mutual certificate validation defeats evil-twin credential capture), DHCP snooping + DAI, and VPN for untrusted networks. Each control also generates loggable violations.

## Mini Quiz

**Q1.** An attacker stands up an AP with the same SSID as the corporate network to harvest user credentials. What is this attack called, and what client-side control best defeats it?

> **A1.** An evil twin. Enforced server-certificate validation under 802.1X (EAP-TLS is strongest) prevents the client from handing credentials to an unauthenticated AP.

**Q2.** Which switch feature mitigates ARP spoofing, and what does it rely on?

> **A2.** Dynamic ARP Inspection (DAI). It validates ARP packets against the DHCP snooping binding table and drops spoofed mappings.

**Q3.** Why does a burst of deauthentication frames matter to a SOC?

> **A3.** Deauth frames can deny service, force a client onto an evil twin, or force a WPA2 reconnect so the attacker captures the 4-way handshake for offline cracking. A sudden spike is anomalous and worth investigating even if service recovers.

## Key Takeaways

1. Wireless attacks are cheap to launch and often invisible to SIEMs that only ingest wired telemetry — know where WIPS, switch, and host wireless logs live.
2. On-path attacks are a position, not a single exploit: ARP spoofing earns the position, DNS spoofing and SSL stripping monetize it.
3. Mutual authentication (EAP-TLS) and integrity controls (DAI, HSTS, VPN) both prevent the attack and produce the logs you'd use to detect it.
