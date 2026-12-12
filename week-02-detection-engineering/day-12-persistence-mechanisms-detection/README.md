# Lab 12: Persistence Mechanisms Detection (4698 / 7045 / Sysmon EventCode=13)

## 1. Objective
Detect and baseline host persistence mechanisms across Windows Scheduled Tasks (`EventCode=4698`), Windows Services (`EventCode=7045`), Sysmon Registry Value Modifications (`EventCode=13`), and Linux scheduled/service logs (`linux_secure` / `syslog`), mapped to **MITRE ATT&CK T1053**, **T1543**, and **T1547**.

---

## 2. Step 1: Scheduled Tasks (`4698`) & New Services (`7045`)

```spl
index=main ((sourcetype="WinEventLog:Security" EventCode=4698) OR (sourcetype="WinEventLog:System" EventCode=7045))
| eval endpoint=if(host=="kali", "kali", "windows-endpoint")
| rex field=_raw "(?:Task Name|Service Name):\s+(?<item_name>[^\r\n<]+)"
| rex field=_raw "(?:Image Path|Command):\s+(?<payload_path>[^\r\n<]+)"
| stats count earliest(_time) as first_seen latest(_time) as last_seen values(item_name) as items values(payload_path) as paths by endpoint sourcetype EventCode
| convert ctime(first_seen) ctime(last_seen)
| sort - count
```

* **Findings (5 Events on `windows-endpoint`):** Recorded `5` `WinEventLog:System` `EventCode=7045` events between `12/12/2026 00:09:36.976` and `12/12/2026 00:10:23.614` for `GameInput Redist Service`, `VirtualBox NDIS6 Bridged Networking Service`, `VirtualBox Service`, `VirtualBox USB Monitor Service`, and `VirtualBox system service`, with `0` `EventCode=4698` scheduled task creations.
* **Detection Tuning Note:** Production alerts on `7045` and `4698` should flag service binaries or task actions pointing to user-writable directories (`\Users\`, `\Temp\`, `\ProgramData\`) or encoded script interpreters.

---

## 3. Step 2: Registry Persistence Modifications (Sysmon `EventCode=13`)

```spl
index=main sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=13
| rex field=_raw "TargetObject:\s+(?<target_obj>[^\r\n<]+)"
| rex field=_raw "Details:\s+(?<reg_details>[^\r\n<]+)"
| eval target=coalesce(TargetObject, target_obj)
| eval details=coalesce(Details, reg_details)
| where match(lower(target), "(run|runonce|winlogon|image file execution options|shell|userinit|currentversion\\\\policies\\\\explorer\\\\run|services\\\\[^\\\\]+\\\\imagepath)")
| stats count earliest(_time) as first_seen latest(_time) as last_seen values(target) as targets values(details) as sample_details by EventCode
| convert ctime(first_seen) ctime(last_seen)
| sort - count
```

* **Findings (594 Events on `windows-endpoint`):** Observed `594` matching `EventCode=13` events between `12/05/2026 13:14:12.045` and `12/12/2026 08:09:48.592`, covering shell/context-menu handlers (`Tailscale`, `7-Zip`, `Git`, `Microsoft Edge`, `VirtualBox`), `RunOnce` (`msedge...`), `Winlogon\Notifications`, service `ImagePath` entries (`VBox*`, `GameInputRedistService`, drivers), and `\` offline recovery hive paths.

---

## 4. Step 3: Linux Cron / Systemd / Service Persistence Check

```spl
index=main sourcetype IN ("linux_secure", "syslog")
| search "CRON" OR "crontab" OR "systemd" OR "systemctl" OR "service"
| stats count earliest(_time) as first_seen latest(_time) as last_seen values(_raw) as sample_events by sourcetype
| convert ctime(first_seen) ctime(last_seen)
| sort - count
```

* **Findings (0 Events Across Last 7 Days):** Returned `0` events between `12/05/2026` and `12/12/2026` because the earlier static Linux log ingestion batch was dated `12/04/2026`, illustrating why continuous log forwarding is required for rolling-window persistence detection.

---

## 5. Next Steps
* **Next Step (Lab 13):** Hunt LSASS credential access attempts using Sysmon process access telemetry (`EventCode=10`) mapped to **MITRE ATT&CK T1003.001 (OS Credential Dumping: LSASS Memory)**.
