# Lab 21: Phase 3 Network & Web Threat Hunting Dashboard
## 1. Objective
Build and validate a five-panel Splunk threat-hunting dashboard (`index=main`, 7-day rolling window) visualizing outbound connections, DNS anomalies, lateral-movement checks, and threat-intel/asset lookup enrichments using live Windows/Sysmon telemetry.
## 2. Telemetry Scope & Lookup Quirks
- **Primary Source:** `WinEventLog:Microsoft-Windows-Sysmon/Operational` (`EventCode=3`, `EventCode=22`) plus `Security`, `Application`, and `System`.
- **Coverage Gap:** No dedicated proxy or web-server sourcetypes in the hunt window.
- **Field Quirks:** `EventCode=3` leaves `Computer` blank (`coalesce(SourceIp, host)`); `EventCode=22` has blank `QueryResults` (`-`) and occasional `<unknown process>`; CIDR checks require `cidrmatch()`.
## 3. Dashboard Panels & Findings
1. **Unmapped Asset KPI** - Tracks distinct `SourceIp` values missing from `asset_inventory.csv`.
2. **Enriched Egress (`EventCode=3`)** - Aggregates ports `80`, `443`, `3389` with `fillnull`.
3. **Bidirectional TI Matches (`EventCode=3`)** - Checks `threat_intel_ips.csv` on both `SourceIp` and `DestinationIp`; clean `0`-hit baseline for RFC 5737 test indicators.
4. **DNS Anomalies (`EventCode=22`)** - Status-first (`error_queries > 0`) filtering; surfaced `wpad` errors and `1460` timeouts.
5. **RDP & Lateral Movement (`3389`)** - `cidrmatch()` enrichment surfaced `<OVERLAY_IP_A>` -> `<OVERLAY_IP_B>` (`medium`).
## 4. OPSEC & Coverage Notes
- Identifiers, profile paths, and overlay peers are sanitized (`<REDACTED>`, `<OVERLAY_IP_A>`, `<OVERLAY_IP_B>`, `<UNMAPPED_HOST_1..3>`).
## 5. Next Steps
- Verify unmapped internal/interface addresses before updating `asset_inventory.csv`, separate `queries < 5` drilldowns, and add `4624`/`4625` (Logon Types `3` and `10`) correlation.
