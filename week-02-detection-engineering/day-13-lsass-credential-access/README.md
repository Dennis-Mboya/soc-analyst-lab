# Lab 13: LSASS Credential Access Detection (Sysmon EventCode=10)

## 1. Objective
Build and validate Search Processing Language (SPL) detection queries for process access attempts targeting `lsass.exe` using Sysmon `EventCode=10` (`ProcessAccess`), classify high-risk `GrantedAccess` permission masks, and audit endpoint Sysmon telemetry coverage mapped to **MITRE ATT&CK T1003.001 (OS Credential Dumping: LSASS Memory)**.

---

## 2. Step 1: Process Access Targeting `lsass.exe` (Sysmon `EventCode=10`)

```spl
index=main sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=10
| rex field=_raw "SourceImage:\s+(?<src_img>[^\r\n<]+)"
| rex field=_raw "TargetImage:\s+(?<tgt_img>[^\r\n<]+)"
| rex field=_raw "GrantedAccess:\s+(?<granted_access>[^\r\n<]+)"
| rex field=_raw "CallTrace:\s+(?<call_trace>[^\r\n<]+)"
| eval source_proc=coalesce(SourceImage, src_img)
| eval target_proc=coalesce(TargetImage, tgt_img)
| eval access_mask=coalesce(GrantedAccess, granted_access)
| where match(lower(target_proc), "\\\\lsass\.exe$")
| stats count earliest(_time) as first_seen latest(_time) as last_seen values(access_mask) as access_rights by source_proc target_proc
| convert ctime(first_seen) ctime(last_seen)
| sort - count
```

* **Findings (0 Events Across Last 7 Days):** Returned `0` events between `12/05/2026` and `12/12/2026` targeting `lsass.exe`.

---

## 3. Step 2: High-Risk `GrantedAccess` Masks & Non-System Callers

```spl
index=main sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=10
| rex field=_raw "SourceImage:\s+(?<src_img>[^\r\n<]+)"
| rex field=_raw "TargetImage:\s+(?<tgt_img>[^\r\n<]+)"
| rex field=_raw "GrantedAccess:\s+(?<granted_access>[^\r\n<]+)"
| eval source_proc=coalesce(SourceImage, src_img)
| eval target_proc=coalesce(TargetImage, tgt_img)
| eval access_mask=coalesce(GrantedAccess, granted_access)
| where match(lower(target_proc), "\\\\lsass\.exe$")
| eval risk_tier=if(match(lower(access_mask), "(0x1010|0x1410|0x1438|0x143a|0x1fffff|0x1f2fff|0x1f3fff)") OR NOT match(lower(source_proc), "^c:\\\\windows\\\\(system32|syswow64)\\\\"), "high-review", "baseline")
| stats count earliest(_time) as first_seen latest(_time) as last_seen values(access_mask) as access_masks by risk_tier source_proc
| convert ctime(first_seen) ctime(last_seen)
| sort - risk_tier - count
```

* **Findings (0 Events Across Last 7 Days):** Returned `0` events matching suspicious memory-read/handle masks (`0x1010`, `0x1410`, `0x1438`, `0x143a`, `0x1fffff`) or non-`System32`/`SysWOW64` callers.

---

## 4. Step 3: Sysmon `EventCode=10` Telemetry Coverage Audit

```spl
index=main sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=10
| rex field=_raw "TargetImage:\s+(?<tgt_img>[^\r\n<]+)"
| eval target_proc=coalesce(TargetImage, tgt_img)
| stats count earliest(_time) as first_seen latest(_time) as last_seen by target_proc
| convert ctime(first_seen) ctime(last_seen)
| sort - count
```

* **Findings (0 of 17,579 Events Matched):** Confirmed `0` `EventCode=10` events across the entire Sysmon log stream over the past 7 days.
* **Detection Engineering Gap:** By default, Sysmon does not enable `ProcessAccess` (`EventCode=10`) unless explicitly defined in the active Sysmon XML policy (`<ProcessAccess onmatch="include">` targeting `lsass.exe`). Auditing for zero-event blind spots ensures `T1003.001` rules do not silently fail due to missing sensor telemetry.

---

## 5. Next Steps
* **Next Step (Lab 14):** Hunt process tree anomalies and parent-child execution chains across Windows and Linux endpoints mapped to **MITRE ATT&CK** (**T1059**, **T1218**, **T1036**).
