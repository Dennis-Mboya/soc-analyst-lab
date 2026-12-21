# SOC Analyst Home Lab & Detection Engineering

A hands-on cybersecurity portfolio documenting the deployment, configuration, log ingestion, SPL detection engineering, and incident investigation workflows of a local **Splunk Enterprise** SIEM home lab.

## Lab Architecture Overview

* **Windows 11 Endpoint Host:** Forwards Windows Event Logs and Sysmon telemetry via Splunk Universal Forwarder over an isolated Oracle VirtualBox Host-Only Network (`192.168.56.x`).
* **Kali Linux SIEM Server VM:** Hosts **Splunk Enterprise 10.6.2.5** (`:8000` Web UI / `:9997` receiving) for log indexing, SPL detection queries, scheduled alerts, and SOC dashboards.

## Security & Sanitization Policy
* Raw telemetry exports (`.log`, `.evtx`, `.csv`, `.json`), installer archives, and environment variables (`.env`) are excluded via `.gitignore`.
* All published lab reports use sanitized host/IP identifiers, redacted session tokens, and reproducible SPL queries rather than unredacted screenshots.

## Lab Roadmap & Implementation Tracker

### Phase 1: SIEM Deployment & Log Ingestion
| Lab | Title | Status | Report |
| :-: | :--- | :-: | :--- |
| 01 | Splunk Enterprise 10.6.2.5 Setup & Internal Telemetry Baseline | Completed | [View Lab](week-01-siem-ingestion/day-01-splunk-siem-baseline/README.md) |
| 02 | Splunk Receiving (`9997`) & Windows Universal Forwarder Setup | Completed | [View Lab](week-01-siem-ingestion/day-02-universal-forwarder-setup/README.md) |
| 03 | Windows Event Logs (`Security`, `System`, `Application`) Ingestion | Completed | [View Lab](week-01-siem-ingestion/day-03-windows-event-logs/README.md) |
| 04 | Sysmon Deployment & Operational Telemetry Forwarding | Completed | [View Lab](week-01-siem-ingestion/day-04-sysmon-deployment/README.md) |
| 05 | Linux Endpoint Syslog & Authentication Log Ingestion | Completed | [View Lab](week-01-siem-ingestion/day-05-linux-syslog-ingestion/README.md) |
| 06 | Core SPL Search Commands, Field Extraction & Statistical Aggregation | Completed | [View Lab](week-01-siem-ingestion/day-06-spl-search-aggregation/README.md) |
| 07 | Phase 1 SIEM Operational Health & Ingestion Dashboard | Completed | [View Lab](week-01-siem-ingestion/day-07-siem-health-dashboard/README.md) |

### Phase 2: Endpoint & Authentication Threat Detection

| Lab | Title | Status | Report |
| :--- | :--- | :--- | :--- |
| 08 | Multi-Source Threat Hunting & Privilege/Execution Baselining | Completed | [View Lab](week-02-detection-engineering/day-08-multi-source-threat-hunting/README.md) |
| 09 | Brute-Force & Failed Authentication Detection (4625 / 4624) | Completed | [View Lab](week-02-detection-engineering/day-09-brute-force-auth-detection/README.md) |
| 10 | Privilege Escalation & Group Membership Auditing (4728 / 4732) | Completed | [View Lab](week-02-detection-engineering/day-10-privilege-escalation-group-auditing/README.md) |
| 11 | Encoded PowerShell & Script Block Hunting (4104) | Completed | [View Lab](week-02-detection-engineering/day-11-encoded-powershell-hunting/README.md) |
| 12 | Persistence Mechanisms Detection (4698 / 7045 / Sysmon 13) | Completed | [View Lab](week-02-detection-engineering/day-12-persistence-mechanisms-detection/README.md) |
| 13 | LSASS Credential Access Detection (Sysmon 10) | Completed | [View Lab](week-02-detection-engineering/day-13-lsass-credential-access/README.md) |
| 14 | Process Tree Anomalies & MITRE ATT&CK Mapping | Completed | [View Lab](week-02-detection-engineering/day-14-process-tree-mitre-mapping/README.md) |
### Phase 3: Network Security Monitoring & Web Attack Analysis

| Lab | Title | Status | Report |
| :--- | :--- | :--- | :--- |
| 15 | Outbound Network & DNS Beaconing Detection (Sysmon 3 / 22) | Completed | [View Lab](week-03-network-web-hunting/day-15-outbound-dns-beaconing/README.md) |
| 16 | HTTP Traffic Baseline & User-Agent Profiling | Completed | [View Lab](week-03-network-web-hunting/day-16-http-baseline-user-agent/README.md) |
| 17 | Web Vulnerability Scanner & Recon Detection | Completed | [View Lab](week-03-network-web-hunting/day-17-web-scanner-recon-detection/README.md) |
| 18 | SQL Injection & XSS Payload Hunting in Web Logs | Completed | [View Lab](week-03-network-web-hunting/day-18-sqli-xss-payload-hunting/README.md) |
| 19 | Internal Lateral Movement & East-West Port Checks | Completed | [View Lab](week-03-network-web-hunting/day-19-internal-lateral-movement/README.md) |
| 20 | Threat-Intel & Asset Lookup Enrichment (`lookup` / `inputlookup`) | Completed | [View Lab](week-03-network-web-hunting/day-20-threat-intel-asset-enrichment/README.md) |
| 21 | Phase 3 Network & Web Threat Hunting Dashboard | Completed | [View Lab](week-03-network-web-hunting/day-21-network-hunting-dashboard/README.md) |
## Phase 4: Automation, Attack Simulations & Incident Response
* **Labs 22-30:** Scheduled Splunk alerts, Python log parser & IOC extractor, automated threat-intel enrichment, two end-to-end atomic attack simulations with full SOC Incident Reports, repository sanitization audit, and capstone review.

