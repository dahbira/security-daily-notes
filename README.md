# Security Daily Notes & Lab Log

Study notes and hands-on records for Security+ (SY0-701), blue-team topics, and a planned Wazuh home SOC. Maintained by Toheeb Adigun Gbolahan.

## Objective

Build a searchable record of concepts, investigation techniques, and lab work while keeping completed evidence separate from plans and study material.

## Current Content

- [Phishing & Social Engineering](notes/2026-12-03-phishing-social-engineering.md) — study notes covering common variants, SOC triage, email authentication, indicators, MITRE ATT&CK mapping, and an illustrative KQL hunting query.

The query is a learning example, not evidence that it has been executed against a tenant.

## Structure and Method

- Notes use `notes/YYYY-MM-DD-<topic>.md`.
- Study notes explain concepts, detection considerations, and review questions.
- Future lab entries should identify the environment, actions actually performed, supporting output, limitations, and follow-up work.

## Tools and Topics

Current note: phishing triage, SPF/DKIM/DMARC, URL and attachment analysis, MITRE ATT&CK, and Microsoft Sentinel/Defender KQL. Planned lab track: Wazuh on the [virtualized-lab-portfolio](https://github.com/dahbira/virtualized-lab-portfolio) environment.

## Home SOC Status

The Wazuh home SOC is a planned track, not yet a published implementation. This repository currently contains no Wazuh configuration, agent inventory, attack-simulation output, alerts, dashboards, or triage timeline.

## Detection Notes and Lessons

- Phishing authentication results are signals rather than a verdict; sender intent, infrastructure, content, and recipient impact also matter.
- A useful triage record should preserve relevant headers and indicators, document scope checks, and distinguish observed facts from hypotheses.
- Sanitise messages, tokens, personal data, and internal addresses before publishing evidence.

## Ethical and Lab Scope

Any future attack simulation or monitoring work must use systems owned by the author or explicitly authorised for testing. Examples and queries are for defensive education; no testing of third-party systems is authorised by this repository.

## Next Steps

- Add further study notes as they are completed.
- Document Wazuh installation and agent enrolment only after performing them, with sanitised evidence.
- For each future simulation, record the authorised action, expected telemetry, observed alert, triage, and detection gaps.
