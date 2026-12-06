# Lab 06: Core SPL Search Commands, Field Extraction & Statistical Aggregation

## 1. Objective
Execute core Search Processing Language (SPL) queries across multi-platform telemetry ingested into `index=main` (Windows Event Logs, Sysmon operational events, and Linux `syslog` / `linux_secure` logs), practicing field extraction (`rex`, `eval`, `coalesce`) and statistical aggregation (`stats`, `top`, `dc`, `values`).

---

## 2. Multi-Source Telemetry Inventory (Last 24 Hours)

```spl
index=main earliest=-24h
| stats count earliest(_time) as first_seen latest(_time) as last_seen by host sourcetype
| convert ctime(first_seen) ctime(last_seen)
| sort - count
```

### Observed Ingestion Summary (7,740 Events Across 6 Sourcetypes)

| Host | Sourcetype | Event Count | Telemetry Scope |
| :--- | :--- | :---: | :--- |
| `windows-endpoint` | `WinEventLog:Microsoft-Windows-Sysmon/Operational` | `3,719` | Endpoint process, file, registry, and DNS activity |
| `windows-endpoint` | `WinEventLog:Security` | `3,332` | Windows authentication, privilege, and audit events |
| `kali` | `syslog` | `315` | Linux system and service journal events |
| `windows-endpoint` | `WinEventLog:Application` | `223` | Windows application logs |
| `windows-endpoint` | `WinEventLog:System` | `138` | Windows OS service and system events |
| `kali` | `linux_secure` | `13` | Linux authentication, `sudo`, and session logs |

---

## 3. Normalization, Field Extraction & Aggregation

### Normalized Log Family & EventCode Breakdown
```spl
index=main earliest=-24h (sourcetype="linux_secure" OR sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" OR sourcetype="WinEventLog:Security")
| rex field=_raw "(?:sudo|sshd)\[(?<pid>\d+)\]"
| eval log_family=case(
    sourcetype=="linux_secure", "Linux Auth",
    sourcetype=="WinEventLog:Microsoft-Windows-Sysmon/Operational", "Windows Sysmon",
    sourcetype LIKE "WinEventLog:%", "Windows Event Log",
    1=1, "Other"
  )
| stats count by log_family sourcetype EventCode
| sort - count
```

* **Key Findings:** High-volume Windows audit and Sysmon telemetry led by `WinEventLog:Security` `EventCode=5379` (`2,700`), Sysmon `EventCode=1` process creation (`1,961` in initial window), Sysmon `EventCode=11` file creation (`1,386`), Sysmon `EventCode=22` DNS queries (`520`), `EventCode=4798` (`462`), and Sysmon `EventCode=13` registry modifications (`447`).

### Process Creation Aggregation & Field Extraction
```spl
index=main earliest=-24h sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| rex field=_raw "Image:\s+(?<proc_image>[^\r\n<]+)"
| eval image_path=coalesce(Image, proc_image)
| stats count dc(image_path) as unique_binaries values(image_path) as binaries by host
| sort - count
```

* **Observed Result:** Host `windows-endpoint` recorded `2,003` Sysmon `EventCode=1` process creation events across `157` unique binaries (`unique_binaries`), including Adobe ARM, Google Updater, Intel Thunderbolt, and Lenovo Vantage service/add-in executables. Grouping by `host` with `coalesce(Image, proc_image)` avoided zero-row results when `Computer` was not populated across all events.

---

## 4. Next Steps
* **Next Step (Lab 07):** Build a SOC / SIEM Operational Health & Ingestion Overview Dashboard in Splunk to visualize host coverage, sourcetype volume, and telemetry flow across Windows and Linux endpoints.
