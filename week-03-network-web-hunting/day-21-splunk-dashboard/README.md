# Lab 21: Phase 3 Network & Threat Hunting Dashboard (Splunk)

## Overview
Built and validated a five-panel Splunk threat-hunting dashboard (`index=main`, 7-day rolling window) using live Windows/Sysmon telemetry rather than placeholder templates. All enrichment joins were tested for field gaps, lookup directionality, and filter bias.

## Telemetry Scope & Data Gaps
- **Primary Source:** `WinEventLog:Microsoft-Windows-Sysmon/Operational` (`EventCode=3` network connections and `EventCode=22` DNS queries) alongside `Security`, `Application`, and `System` logs.
- **Missing Dedicated Edge Logs:** No dedicated proxy or web-server sourcetypes were present during the hunt window.
- **Field & Lookup Quirks:**
  - Sysmon `EventCode=3` left `Computer` blank; asset joins used `coalesce(SourceIp, host)` against `asset_inventory.csv`.
  - Sysmon `EventCode=22` had blank `QueryResults` (`-`) and occasional `<unknown process>` entries in `Image`; process paths referencing user profiles were sanitized to `C:\Users\<REDACTED>\...`.
  - Splunk `eval` CIDR checks required `cidrmatch()` (not `cidmatch()`).

## Dashboard Panels
1. **Unmapped Asset KPI:** Tracks distinct `SourceIp` values missing from `asset_inventory.csv` so inventory drift remains visible instead of being masked.
2. **Enriched Egress (`EventCode=3`):** Aggregates outbound connections (`80`, `443`, `3389`) with `fillnull` preservation so unmapped interfaces stay auditable.
3. **Bidirectional TI Matches (`EventCode=3`):** Evaluates `threat_intel_ips.csv` against both `DestinationIp` and `SourceIp` (`outbound`, `inbound`, `both`). Confirmed a clean negative baseline (`0` matches across `EventCode=3` and all of `index=main` for documentation/test indicators).
4. **DNS Anomalies (`EventCode=22`):** Uses status-first error aggregation (`error_queries > 0`) to avoid the `QueryStatus!="0" OR queries < 5` noise trap. Surfaced `wpad` failures (`10051`, `10065`, `1460`, `9003`, `123`, `4312`, `9701`), elevated error ratios on code-hosting endpoints, and transient `1460` timeouts on browser/SaaS traffic.
5. **RDP & Lateral Movement (`3389`):** Enriches source and destination peers via `asset_inventory.csv` and classifies CIDR scope with `cidrmatch()`. Surfaced an `overlay-to-overlay` remote-desktop session (`<OVERLAY_IP_A>` -> `<OVERLAY_IP_B>`, both mapped as `medium` criticality).

## Triage & Next Steps
- Verify unmapped internal/interface addresses (`<UNMAPPED_HOST_1..3>`) against network documentation before updating `asset_inventory.csv`.
- Move `queries < 5` (with verified latency/CDN probes excluded after triage) into a separate drilldown panel.
- Add Windows logon correlation (`4624`/`4625`, Logon Types `3` and `10`) when expanding east-west hunting.
