# Lab 07: Phase 1 SIEM Operational Health & Ingestion Dashboard

## 1. Objective
Build a centralized Classic Dashboard in Splunk Enterprise `10.6.2.5` (`Phase 1 - SIEM Operational Health & Ingestion Overview`, ID `phase_1_siem_operational_health`) to monitor 24-hour ingestion volume, endpoint coverage, log-family trends over time, and last-seen timestamps while normalizing local endpoint labels for portfolio OPSEC.

---

## 2. Dashboard Architecture & Panels

| Panel Title | Visualization | SPL Pattern & Normalization |
| :--- | :--- | :--- |
| **Total Ingested Events (24h)** | Single Value | `index=main earliest=-24h \| stats count` |
| **Events by Normalized Endpoint & Sourcetype** | Stacked Column Chart | Normalizes non-`kali` hosts to `windows-endpoint` via `eval endpoint=if(host=="kali", "kali", "windows-endpoint")` |
| **Ingestion Volume Over Time by Log Family** | Line Chart (`span=1h`) | Groups events into `Windows Sysmon`, `Windows Event Logs`, `Linux Syslog & Auth`, and `Other` via `timechart` |
| **Endpoint Last-Seen & Event Breakdown** | Statistics Table | Reports `count`, `first_seen`, and `last_seen` per normalized `endpoint` and `sourcetype` |

---

## 3. Observed Telemetry & Operational Verification

* **Total 24-Hour Volume:** `5,522` events rendered in the single-value health counter during dashboard validation.
* **Normalized Endpoint Breakdown (`windows-endpoint`):**
  * `WinEventLog:Security`: `2,849` events
  * `WinEventLog:Microsoft-Windows-Sysmon/Operational`: `2,413` events
  * `WinEventLog:Application`: `170` events
  * `WinEventLog:System`: `90` events
* **Dashboard Definition:** Exported to [`dashboard.xml`](dashboard.xml).

---

## 4. Phase 1 Completion & Transition to Phase 2
With **Lab 07** complete, **Week 1 / Phase 1 (SIEM Ingestion & Telemetry Baseline)** is finished across Windows Event Logs, Sysmon, Linux journald exports, core SPL aggregation, and operational dashboarding. Next up is **Phase 2 (Detection Engineering & Threat Hunting)**.
